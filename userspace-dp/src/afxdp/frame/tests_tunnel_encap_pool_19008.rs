//! #19008 fail-on-revert tests for pool-backed GRE and WireGuard tunnel egress.
//!
//! Covers:
//!   - Byte-for-byte wire parity over `0xEE`-poisoned recycled `PooledBuffer`s
//!     for GRE (IPv4/IPv6 outer, IPv4/IPv6 inner, VLAN tagged/untagged, with/
//!     without GRE key) and WireGuard (IPv4/IPv6 outer, IPv4/IPv6 inner,
//!     VLAN tagged/untagged, mandatory UDPv6 checksum, AEAD decrypt parity).
//!   - Warm thread-local `redirect_pool` + ephemeral inner-scratch zero-allocation
//!     pins via `crate::test_alloc::count_allocs` for GRE, WireGuard, plain copy-
//!     fallback, and multi-segment TCP over GRE & WireGuard.
//!   - Failure-path buffer recycling (MTU exceeded, NoSession, mismatched outer
//!     address family, unknown tunnel kind).
//!   - Pool exhaustion graceful fallback, bounded pool cap (`MAX_POOLED_BUFFERS`),
//!     simultaneous multi-batch ownership without aliasing, and cross-worker
//!     recycle / drop safety.

use super::*;
use crate::afxdp::cos::redirect_pool::{self, PooledBuffer};
use crate::afxdp::gre::{encapsulate_native_gre_frame, GRE_FLAG_KEY};
const GRE_PROTO_IPV4: u16 = 0x0800;
const GRE_PROTO_IPV6: u16 = 0x86dd;
use crate::afxdp::wg::session::{SessionRole, WgSession};
use crate::afxdp::wg::{WgEngine, WgEngineConfig, WgPeerConfig};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

const TUN_ID_GRE: u16 = 1;
const TUN_ID_WG: u16 = 2;
const LOGICAL_IFINDEX: i32 = 362;
const PHYS_EGRESS_IFINDEX: i32 = 12;
const OUTER_DST_MAC: [u8; 6] = [0x02, 0x39, 0x78, 0x00, 0x00, 0x01];
const OUTER_SRC_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x50, 0x08];
const INNER_SRC_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 100);
const INNER_DST_V4: Ipv4Addr = Ipv4Addr::new(10, 255, 192, 41);
const INNER_SRC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x61, 0, 0, 0, 0, 0x100);
const INNER_DST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xc0, 0, 0, 0, 0, 0x41);
const OUTER_SRC_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const OUTER_DST_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const OUTER_SRC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 8);
const OUTER_DST_V6: Ipv6Addr = Ipv6Addr::new(0x2602, 0xffd3, 0, 2, 0, 0, 0, 7);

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

fn established_wg_pair(peer_ep: SocketAddr, allowed_cidrs: &[&str]) -> (WgEngine, WgEngine) {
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
            allowed_ips: allowed_cidrs.iter().map(|c| c.parse().unwrap()).collect(),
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
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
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
    let init_local = 0xaaaa_1908u32;
    let resp_local = 0xbbbb_1908u32;
    init_engine
        .install_session(
            &resp_pub,
            Arc::new(WgSession::new_with_role(
                init_xport,
                init_local,
                resp_local,
                resp_pub,
                SessionRole::Initiator,
                now,
            )),
        )
        .unwrap();
    let resp_session = Arc::new(WgSession::new_with_role(
        resp_xport,
        resp_local,
        init_local,
        init_pub,
        SessionRole::Responder,
        now,
    ));
    resp_session.mark_confirmed();
    resp_engine
        .install_session(&init_pub, resp_session)
        .unwrap();
    (init_engine, resp_engine)
}

fn build_inner_udp_v4(payload: &[u8], df: bool, tos: u8) -> (Vec<u8>, ForwardPacketMeta) {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut frame = vec![0u8; 14 + ip_len];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x01, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0x00, 0x00, 0x01]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[1] = tos;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    ip[6..8].copy_from_slice(&(if df { 0x4000u16 } else { 0u16 }).to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_UDP;
    ip[12..16].copy_from_slice(&INNER_SRC_V4.octets());
    ip[16..20].copy_from_slice(&INNER_DST_V4.octets());
    let ip_csum = checksum16(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    ip[20..22].copy_from_slice(&4000u16.to_be_bytes());
    ip[22..24].copy_from_slice(&5000u16.to_be_bytes());
    ip[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    ip[28..28 + payload.len()].copy_from_slice(payload);
    let udp_csum = checksum16_ipv4(INNER_SRC_V4, INNER_DST_V4, PROTO_UDP, &ip[20..]);
    ip[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    let meta = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: frame.len() as u16,
        ..Default::default()
    };
    (frame, meta)
}

fn build_inner_udp_v6(payload: &[u8], tc: u8) -> (Vec<u8>, ForwardPacketMeta) {
    let udp_len = 8 + payload.len();
    let mut frame = vec![0u8; 14 + 40 + udp_len];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x01, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0x00, 0x00, 0x02]);
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x60 | (tc >> 4);
    ip[1] = tc << 4;
    ip[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    ip[6] = PROTO_UDP;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&INNER_SRC_V6.octets());
    ip[24..40].copy_from_slice(&INNER_DST_V6.octets());
    ip[40..42].copy_from_slice(&4001u16.to_be_bytes());
    ip[42..44].copy_from_slice(&5001u16.to_be_bytes());
    ip[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    ip[48..48 + payload.len()].copy_from_slice(payload);
    let mut csum = checksum16_ipv6(INNER_SRC_V6, INNER_DST_V6, PROTO_UDP, &ip[40..]);
    if csum == 0 {
        csum = 0xffff;
    }
    ip[46..48].copy_from_slice(&csum.to_be_bytes());
    let meta = ForwardPacketMeta {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 54,
        pkt_len: frame.len() as u16,
        ..Default::default()
    };
    (frame, meta)
}

fn build_inner_tcp_v4(payload_len: usize) -> (Vec<u8>, ForwardPacketMeta) {
    let tcp_len = 20 + payload_len;
    let ip_len = 20 + tcp_len;
    let mut frame = vec![0u8; 14 + ip_len];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x01, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0x00, 0x00, 0x03]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0x2222u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&INNER_SRC_V4.octets());
    ip[16..20].copy_from_slice(&INNER_DST_V4.octets());
    let ip_csum = checksum16(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    let tcp = &mut ip[20..];
    tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[4..8].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&0x0506_0708u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18; // PSH|ACK
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    for (i, byte) in tcp[20..].iter_mut().enumerate() {
        *byte = ((i * 31 + 7) & 0xff) as u8;
    }
    let tcp_csum = checksum16_ipv4(INNER_SRC_V4, INNER_DST_V4, PROTO_TCP, &ip[20..]);
    ip[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    let meta = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: frame.len() as u16,
        ..Default::default()
    };
    (frame, meta)
}

fn build_inner_tcp_v6(payload_len: usize) -> (Vec<u8>, ForwardPacketMeta) {
    let tcp_len = 20 + payload_len;
    let mut frame = vec![0u8; 14 + 40 + tcp_len];
    frame[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x01, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0x00, 0x00, 0x04]);
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    ip[6] = PROTO_TCP;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&INNER_SRC_V6.octets());
    ip[24..40].copy_from_slice(&INNER_DST_V6.octets());
    let tcp = &mut ip[40..];
    tcp[0..2].copy_from_slice(&12346u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&0x5566_7788u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x18; // PSH|ACK
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    for (i, byte) in tcp[20..].iter_mut().enumerate() {
        *byte = ((i * 19 + 13) & 0xff) as u8;
    }
    let tcp_csum = checksum16_ipv6(INNER_SRC_V6, INNER_DST_V6, PROTO_TCP, &ip[40..]);
    ip[56..58].copy_from_slice(&tcp_csum.to_be_bytes());
    let meta = ForwardPacketMeta {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 54,
        pkt_len: frame.len() as u16,
        ..Default::default()
    };
    (frame, meta)
}

fn gre_forwarding_state(
    outer_family: i32,
    key: u32,
    vlan_id: u16,
    outer_mtu: usize,
    clear_df: bool,
) -> (ForwardingState, SessionDecision) {
    let mut state = ForwardingState::default();
    let (source, destination) = if outer_family == libc::AF_INET {
        (IpAddr::V4(OUTER_SRC_V4), IpAddr::V4(OUTER_DST_V4))
    } else {
        (IpAddr::V6(OUTER_SRC_V6), IpAddr::V6(OUTER_DST_V6))
    };
    state.tunnel_endpoints.insert(
        TUN_ID_GRE,
        TunnelEndpoint {
            id: TUN_ID_GRE,
            logical_ifindex: LOGICAL_IFINDEX,
            mtu: 0,
            interface_label: "gr-0/0/0.0".to_string(),
            interface: "gr-0/0/0.0".to_string(),
            redundancy_group: 0,
            mode: "gre".to_string(),
            kind: TunnelKind::Gre,
            outer_family,
            source,
            destination,
            key,
            ttl: 64,
            clear_dont_fragment_bit: clear_df,
            transport_table: "inet.0".to_string(),
            wg_listen_port: 0,
            wg_local_privkey: zeroize::Zeroizing::new([0u8; 32]),
            wg_peers: Vec::new(),
        },
    );
    state.tunnel_interfaces.insert(LOGICAL_IFINDEX);
    state.egress.insert(
        LOGICAL_IFINDEX,
        EgressInterface {
            bind_ifindex: PHYS_EGRESS_IFINDEX,
            vlan_id,
            mtu: outer_mtu,
            src_mac: OUTER_SRC_MAC,
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(OUTER_SRC_V4),
            primary_v6: Some(OUTER_SRC_V6),
        },
    );
    state.egress.insert(
        PHYS_EGRESS_IFINDEX,
        EgressInterface {
            bind_ifindex: PHYS_EGRESS_IFINDEX,
            vlan_id,
            mtu: outer_mtu,
            src_mac: OUTER_SRC_MAC,
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(OUTER_SRC_V4),
            primary_v6: Some(OUTER_SRC_V6),
        },
    );
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: LOGICAL_IFINDEX,
            tx_ifindex: PHYS_EGRESS_IFINDEX,
            tunnel_endpoint_id: TUN_ID_GRE,
            next_hop: Some(destination),
            neighbor_mac: Some(OUTER_DST_MAC),
            src_mac: Some(OUTER_SRC_MAC),
            tx_vlan_id: vlan_id,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: PHYS_EGRESS_IFINDEX,
        },
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    (state, decision)
}

fn wg_forwarding_state(
    outer_v6: bool,
    vlan_id: u16,
    outer_mtu: usize,
) -> (ForwardingState, SessionDecision, WgEngine) {
    let peer_ep = if outer_v6 {
        SocketAddr::new(IpAddr::V6(OUTER_DST_V6), 51820)
    } else {
        SocketAddr::new(IpAddr::V4(OUTER_DST_V4), 51820)
    };
    let (init_engine, resp_engine) =
        established_wg_pair(peer_ep, &["10.255.192.0/24", "2001:db8:c0::/48"]);
    let mut state = ForwardingState::default();
    state.tunnel_endpoints.insert(
        TUN_ID_WG,
        TunnelEndpoint {
            id: TUN_ID_WG,
            logical_ifindex: LOGICAL_IFINDEX,
            mtu: 0,
            interface_label: "wg0.0".to_string(),
            interface: "wg0.0".to_string(),
            redundancy_group: 0,
            mode: "wireguard".to_string(),
            kind: TunnelKind::WireGuard,
            outer_family: if outer_v6 { libc::AF_INET6 } else { libc::AF_INET },
            source: if outer_v6 {
                IpAddr::V6(OUTER_SRC_V6)
            } else {
                IpAddr::V4(OUTER_SRC_V4)
            },
            destination: if outer_v6 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            },
            key: 0,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: "inet.0".to_string(),
            wg_listen_port: 51820,
            wg_local_privkey: zeroize::Zeroizing::new([0u8; 32]),
            wg_peers: Vec::new(),
        },
    );
    state.tunnel_interfaces.insert(LOGICAL_IFINDEX);
    state.wg_engines.insert(TUN_ID_WG, Arc::new(init_engine));
    state.egress.insert(
        LOGICAL_IFINDEX,
        EgressInterface {
            bind_ifindex: PHYS_EGRESS_IFINDEX,
            vlan_id,
            mtu: 1420,
            src_mac: OUTER_SRC_MAC,
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 255, 192, 42)),
            primary_v6: Some(Ipv6Addr::new(0x2001, 0xdb8, 0xc0, 0, 0, 0, 0, 0x42)),
        },
    );
    state.egress.insert(
        PHYS_EGRESS_IFINDEX,
        EgressInterface {
            bind_ifindex: PHYS_EGRESS_IFINDEX,
            vlan_id,
            mtu: outer_mtu,
            src_mac: OUTER_SRC_MAC,
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some(OUTER_SRC_V4),
            primary_v6: Some(OUTER_SRC_V6),
        },
    );
    if outer_v6 {
        let nh = Ipv6Addr::new(0x2602, 0xffd3, 0, 2, 0, 0, 0, 1);
        state.routes_v6.insert(
            "inet.0".to_string(),
            vec![crate::afxdp::types::RouteEntryV6::single(
                crate::prefix::PrefixV6::from_net("2602:ffd3:0:2::/64".parse().unwrap()),
                PHYS_EGRESS_IFINDEX,
                0,
                Some(nh),
                false,
                String::new(),
                0,
            )],
        );
        state.neighbors.insert(
            (PHYS_EGRESS_IFINDEX, IpAddr::V6(nh)),
            NeighborEntry { mac: OUTER_DST_MAC },
        );
    } else {
        let nh = Ipv4Addr::new(203, 0, 113, 1);
        state.routes_v4.insert(
            "inet.0".to_string(),
            vec![crate::afxdp::types::RouteEntryV4::single(
                crate::prefix::PrefixV4::from_net("203.0.113.0/24".parse().unwrap()),
                PHYS_EGRESS_IFINDEX,
                0,
                Some(nh),
                false,
                String::new(),
                0,
            )],
        );
        state.neighbors.insert(
            (PHYS_EGRESS_IFINDEX, IpAddr::V4(nh)),
            NeighborEntry { mac: OUTER_DST_MAC },
        );
    }
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: LOGICAL_IFINDEX,
            tx_ifindex: PHYS_EGRESS_IFINDEX,
            tunnel_endpoint_id: TUN_ID_WG,
            next_hop: Some(peer_ep.ip()),
            neighbor_mac: Some(OUTER_DST_MAC),
            src_mac: Some(OUTER_SRC_MAC),
            tx_vlan_id: vlan_id,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: PHYS_EGRESS_IFINDEX,
        },
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    (state, decision, resp_engine)
}

fn seed_poisoned_pool_and_scratch(count: usize, cap: usize) {
    redirect_pool::clear_for_test();
    // Poison ephemeral scratch with 0xEE so any unwritten inner byte would leak.
    redirect_pool::with_ephemeral_build_buf(cap, |slice| slice.fill(0xEE));
    for _ in 0..count {
        let mut dirty = Vec::with_capacity(cap);
        dirty.resize(cap, 0xEE);
        redirect_pool::recycle(PooledBuffer::from(dirty));
    }
}

#[test]
fn gre_pool_backed_encap_wire_parity_across_v4_v6_vlan_and_key_19008() {
    let payload = b"gre-pool-parity-payload-19008-abcdefgh";
    let (inner_v4_df, meta_v4) = build_inner_udp_v4(payload, true, (46 << 2) | 0x02);
    let (inner_v4_nodf, _) = build_inner_udp_v4(payload, false, (26 << 2) | 0x01);
    let (inner_v6, meta_v6) = build_inner_udp_v6(payload, (34 << 2) | 0x02);

    let cases: &[(i32, u32, u16, bool, &[u8], ForwardPacketMeta)] = &[
        (libc::AF_INET, 0, 0, false, &inner_v4_df, meta_v4),
        (libc::AF_INET, 0x1122_3344, 80, false, &inner_v4_df, meta_v4),
        (libc::AF_INET, 0x1122_3344, 80, true, &inner_v4_nodf, meta_v4),
        (libc::AF_INET, 0, 0, false, &inner_v6, meta_v6),
        (libc::AF_INET6, 0, 0, false, &inner_v4_df, meta_v4),
        (libc::AF_INET6, 0x5566_7788, 80, false, &inner_v4_df, meta_v4),
        (libc::AF_INET6, 0, 80, false, &inner_v6, meta_v6),
        (libc::AF_INET6, 0x5566_7788, 0, false, &inner_v6, meta_v6),
    ];

    for &(outer_family, key, vlan_id, clear_df, inner_frame, meta) in cases {
        let (state, decision) = gre_forwarding_state(outer_family, key, vlan_id, 1500, clear_df);

        // Cold build (fresh zeroed buffers).
        redirect_pool::clear_for_test();
        let (cold, commit) = build_forwarded_frame_from_frame(
            inner_frame,
            meta,
            &decision,
            &state,
            false,
            None,
            None,
        )
        .expect("cold GRE build");
        assert!(commit.is_none());
        let cold_bytes = cold.buf.clone();
        redirect_pool::recycle(cold);

        // Warm build over 0xEE-poisoned pool + 0xEE-poisoned ephemeral scratch.
        seed_poisoned_pool_and_scratch(1, 2048);
        let (poisoned, commit) = build_forwarded_frame_from_frame(
            inner_frame,
            meta,
            &decision,
            &state,
            false,
            None,
            None,
        )
        .expect("poisoned GRE build");
        assert!(commit.is_none());
        assert_eq!(
            redirect_pool::len_for_test(),
            0,
            "GRE encap must consume the pooled buffer"
        );
        let outer_eth_len = if vlan_id > 0 { 18 } else { 14 };
        let outer_ip_len = if outer_family == libc::AF_INET { 20 } else { 40 };
        let gre_len = if key != 0 { 8 } else { 4 };

        if outer_family == libc::AF_INET && clear_df {
            // DF-clear IPv4 outer increments IP-ID per frame (and updates IPv4
            // header checksum), so ip[4..6] and ip[10..12] can legitimately
            // contain 0xEE under parallel test ticks; verify every other byte
            // carries no 0xEE poison and matches cold_bytes verbatim, and verify
            // the outer IPv4 header checksum independently.
            assert!(
                !poisoned[..outer_eth_len + 4].contains(&0xEE)
                    && !poisoned[outer_eth_len + 6..outer_eth_len + 10].contains(&0xEE)
                    && !poisoned[outer_eth_len + 12..].contains(&0xEE),
                "GRE DF-clear encap must overwrite every non-ID/non-csum byte"
            );
            assert_eq!(poisoned.len(), cold_bytes.len());
            assert_eq!(&poisoned[..outer_eth_len + 4], &cold_bytes[..outer_eth_len + 4]);
            assert_eq!(
                &poisoned[outer_eth_len + 6..outer_eth_len + 10],
                &cold_bytes[outer_eth_len + 6..outer_eth_len + 10]
            );
            assert_eq!(&poisoned[outer_eth_len + 12..], &cold_bytes[outer_eth_len + 12..]);
            assert_eq!(checksum16(&poisoned[outer_eth_len..outer_eth_len + 20]), 0);
        } else {
            assert!(
                !poisoned.contains(&0xEE),
                "GRE encap must overwrite every byte (no 0xEE poison leakage)"
            );
            assert_eq!(
                poisoned.as_slice(),
                cold_bytes.as_slice(),
                "GRE poisoned pooled build must be byte-for-byte identical to cold build"
            );
        }

        // Verify GRE header fields and inner payload fidelity.
        let gre_start = outer_eth_len + outer_ip_len;
        let expected_flags = if key != 0 { GRE_FLAG_KEY } else { 0 };
        let expected_proto = if meta.addr_family as i32 == libc::AF_INET {
            GRE_PROTO_IPV4
        } else {
            GRE_PROTO_IPV6
        };
        assert_eq!(
            u16::from_be_bytes([poisoned[gre_start], poisoned[gre_start + 1]]),
            expected_flags
        );
        assert_eq!(
            u16::from_be_bytes([poisoned[gre_start + 2], poisoned[gre_start + 3]]),
            expected_proto
        );
        if key != 0 {
            assert_eq!(
                u32::from_be_bytes(poisoned[gre_start + 4..gre_start + 8].try_into().unwrap()),
                key
            );
        }
        let inner_out = &poisoned[gre_start + gre_len..];
        let payload_off = if meta.addr_family as i32 == libc::AF_INET {
            28
        } else {
            48
        };
        assert_eq!(&inner_out[payload_off..], payload);
        redirect_pool::recycle(poisoned);
    }
}

#[test]
fn wireguard_pool_backed_encap_wire_parity_v4_and_v6_19008() {
    let payload = b"wg-pool-parity-payload-19008-0123456789";
    let (inner_v4, meta_v4) = build_inner_udp_v4(payload, true, (46 << 2) | 0x01);
    let (inner_v6, meta_v6) = build_inner_udp_v6(payload, (34 << 2) | 0x02);

    for &(outer_v6, vlan_id, inner_frame, meta) in &[
        (false, 0u16, inner_v4.as_slice(), meta_v4),
        (false, 80u16, inner_v4.as_slice(), meta_v4),
        (false, 80u16, inner_v6.as_slice(), meta_v6),
        (true, 0u16, inner_v4.as_slice(), meta_v4),
        (true, 80u16, inner_v4.as_slice(), meta_v4),
        (true, 80u16, inner_v6.as_slice(), meta_v6),
    ] {
        let (state, decision, resp_engine) = wg_forwarding_state(outer_v6, vlan_id, 1500);
        seed_poisoned_pool_and_scratch(1, 2048);

        let (encapped, commit) = build_forwarded_frame_from_frame(
            inner_frame,
            meta,
            &decision,
            &state,
            false,
            None,
            None,
        )
        .expect("WG build over poisoned pool");
        assert!(commit.is_some(), "WG build must return deferred commit");
        assert_eq!(
            redirect_pool::len_for_test(),
            0,
            "WG encap must consume the pooled buffer"
        );

        let eth_len = if vlan_id > 0 { 18 } else { 14 };
        let ip_len = if outer_v6 { 40 } else { 20 };
        let udp_start = eth_len + ip_len;
        let wg_start = udp_start + 8;

        let expected_tos = if meta.addr_family as i32 == libc::AF_INET {
            (46u8 << 2) | 0x01
        } else {
            (34u8 << 2) | 0x02
        };
        let expected_udp_len = encapped.len() - udp_start;

        assert_eq!(&encapped[0..6], &OUTER_DST_MAC);
        assert_eq!(&encapped[6..12], &OUTER_SRC_MAC);
        if vlan_id > 0 {
            assert_eq!(&encapped[12..14], &[0x81, 0x00]);
            assert_eq!(u16::from_be_bytes([encapped[14], encapped[15]]), vlan_id);
        }
        // Verify outer UDP header fields (ports + length) across both families.
        assert_eq!(
            u16::from_be_bytes([encapped[udp_start], encapped[udp_start + 1]]),
            51820,
            "outer UDP src port must equal WG listen port"
        );
        assert_eq!(
            u16::from_be_bytes([encapped[udp_start + 2], encapped[udp_start + 3]]),
            51820,
            "outer UDP dst port must equal WG peer port"
        );
        assert_eq!(
            u16::from_be_bytes([encapped[udp_start + 4], encapped[udp_start + 5]]) as usize,
            expected_udp_len,
            "outer UDP length must equal remaining frame bytes"
        );
        // Verify WG transport-data header type (4) and zeroed reserved bytes [1..4].
        assert_eq!(encapped[wg_start], 4, "WG header type must be transport data (4)");
        assert_eq!(
            &encapped[wg_start + 1..wg_start + 4],
            &[0, 0, 0],
            "WG header reserved bytes must be zeroed (no 0xEE poison)"
        );

        if outer_v6 {
            assert_eq!(&encapped[eth_len - 2..eth_len], &[0x86, 0xdd]);
            assert_eq!(encapped[eth_len], 0x60 | (expected_tos >> 4), "outer IPv6 ver + TC high");
            assert_eq!(encapped[eth_len + 1], expected_tos << 4, "outer IPv6 TC low + flow label high");
            assert_eq!(&encapped[eth_len + 2..eth_len + 4], &[0, 0], "outer IPv6 flow label low");
            assert_eq!(
                u16::from_be_bytes([encapped[eth_len + 4], encapped[eth_len + 5]]) as usize,
                expected_udp_len,
                "outer IPv6 payload length must equal UDP length"
            );
            assert_eq!(encapped[eth_len + 6], PROTO_UDP);
            assert_eq!(encapped[eth_len + 7], 64, "outer IPv6 hop limit");
            assert_eq!(&encapped[eth_len + 8..eth_len + 24], &OUTER_SRC_V6.octets());
            assert_eq!(&encapped[eth_len + 24..eth_len + 40], &OUTER_DST_V6.octets());
            let udp_csum = u16::from_be_bytes([encapped[udp_start + 6], encapped[udp_start + 7]]);
            assert_ne!(udp_csum, 0, "IPv6 outer UDP checksum is mandatory");
            assert_eq!(
                checksum16_ipv6(OUTER_SRC_V6, OUTER_DST_V6, PROTO_UDP, &encapped[udp_start..]),
                0,
                "IPv6 outer UDP checksum must verify cleanly"
            );
        } else {
            assert_eq!(&encapped[eth_len - 2..eth_len], &[0x08, 0x00]);
            assert_eq!(encapped[eth_len], 0x45, "outer IPv4 ver+IHL");
            assert_eq!(encapped[eth_len + 1], expected_tos, "outer IPv4 TOS/DSCP+ECN");
            assert_eq!(
                u16::from_be_bytes([encapped[eth_len + 2], encapped[eth_len + 3]]) as usize,
                20 + expected_udp_len,
                "outer IPv4 total_len"
            );
            assert_eq!(encapped[eth_len + 6] & 0x40, 0, "WG IPv4 outer DF must be clear");
            assert_eq!(encapped[eth_len + 8], 64, "outer IPv4 TTL");
            assert_eq!(encapped[eth_len + 9], PROTO_UDP);
            assert_eq!(checksum16(&encapped[eth_len..eth_len + 20]), 0);
            assert_eq!(&encapped[eth_len + 12..eth_len + 16], &OUTER_SRC_V4.octets());
            assert_eq!(&encapped[eth_len + 16..eth_len + 20], &OUTER_DST_V4.octets());
            assert_eq!(
                &encapped[udp_start + 6..udp_start + 8],
                &[0, 0],
                "IPv4 outer UDP checksum must be zeroed (no 0xEE poison)"
            );
        }

        // Decrypt with real responder WgEngine and confirm exact inner payload & decremented TTL/HopLimit.
        let mut decrypted = vec![0u8; 2048];
        let decap = resp_engine
            .try_decap(&encapped[wg_start..], &mut decrypted)
            .expect("responder must decrypt pooled WG record");
        let inner_out = &decrypted[..decap.len];
        if meta.addr_family as i32 == libc::AF_INET {
            assert_eq!(inner_out[0] >> 4, 4);
            assert_eq!(inner_out[8], 63, "inner IPv4 TTL must be decremented");
            assert_eq!(checksum16(&inner_out[..20]), 0);
            assert_eq!(&inner_out[28..28 + payload.len()], payload);
        } else {
            assert_eq!(inner_out[0] >> 4, 6);
            assert_eq!(inner_out[7], 63, "inner IPv6 Hop Limit must be decremented");
            assert_eq!(&inner_out[48..48 + payload.len()], payload);
        }
        redirect_pool::recycle(encapped);
    }
}

#[test]
fn gre_and_wg_warm_pool_zero_allocations_19008() {
    let payload = b"warm-pool-zero-alloc-19008-steady-state-frame";
    let (inner_v4, meta_v4) = build_inner_udp_v4(payload, true, 0);
    let (inner_v6, meta_v6) = build_inner_udp_v6(payload, 0);

    // 1. GRE IPv4 outer (with key + VLAN) and GRE IPv6 outer (with VLAN).
    for &(outer_family, key, vlan_id, inner_frame, meta) in &[
        (libc::AF_INET, 0xdead_beefu32, 80u16, inner_v4.as_slice(), meta_v4),
        (libc::AF_INET6, 0u32, 80u16, inner_v6.as_slice(), meta_v6),
    ] {
        let (state, decision) = gre_forwarding_state(outer_family, key, vlan_id, 1500, false);
        redirect_pool::clear_for_test();
        let (warm, _) = build_forwarded_frame_from_frame(
            inner_frame,
            meta,
            &decision,
            &state,
            false,
            None,
            None,
        )
        .expect("GRE warm");
        redirect_pool::recycle(warm);
        assert_eq!(redirect_pool::len_for_test(), 1);
        let fills_before = redirect_pool::growth_zerofills_for_test();

        let (measured, allocs) = crate::test_alloc::count_allocs(|| {
            build_forwarded_frame_from_frame(
                inner_frame,
                meta,
                &decision,
                &state,
                false,
                None,
                None,
            )
            .expect("GRE measured")
        });
        assert_eq!(allocs, 0, "#19008: warmed GRE egress must perform 0 heap allocations");
        assert_eq!(
            redirect_pool::len_for_test(),
            0,
            "warmed GRE egress must consume the recycled PooledBuffer"
        );
        assert_eq!(
            redirect_pool::growth_zerofills_for_test(),
            fills_before,
            "warmed same-size GRE egress must perform 0 growth zero-fills"
        );
        redirect_pool::recycle(measured.0);
    }

    // 2. WireGuard IPv4 outer and WireGuard IPv6 outer.
    for &(outer_v6, inner_frame, meta) in &[
        (false, inner_v4.as_slice(), meta_v4),
        (true, inner_v6.as_slice(), meta_v6),
    ] {
        let (state, decision, _resp) = wg_forwarding_state(outer_v6, 80, 1500);
        redirect_pool::clear_for_test();
        let (warm, _) = build_forwarded_frame_from_frame(
            inner_frame,
            meta,
            &decision,
            &state,
            false,
            None,
            None,
        )
        .expect("WG warm");
        redirect_pool::recycle(warm);
        assert_eq!(redirect_pool::len_for_test(), 1);
        let fills_before = redirect_pool::growth_zerofills_for_test();

        let (measured, allocs) = crate::test_alloc::count_allocs(|| {
            build_forwarded_frame_from_frame(
                inner_frame,
                meta,
                &decision,
                &state,
                false,
                None,
                None,
            )
            .expect("WG measured")
        });
        assert_eq!(allocs, 0, "#19008: warmed WireGuard egress must perform 0 heap allocations");
        assert_eq!(
            redirect_pool::len_for_test(),
            0,
            "warmed WG egress must consume the recycled PooledBuffer"
        );
        assert_eq!(
            redirect_pool::growth_zerofills_for_test(),
            fills_before,
            "warmed same-size WG egress must perform 0 growth zero-fills"
        );
        redirect_pool::recycle(measured.0);
    }

    // 3. Plain non-tunnel copy-fallback build also hits the pool with 0 allocations.
    let (state, mut plain_decision) = gre_forwarding_state(libc::AF_INET, 0, 80, 1500, false);
    plain_decision.resolution.tunnel_endpoint_id = 0;
    redirect_pool::clear_for_test();
    let (warm, _) = build_forwarded_frame_from_frame(
        &inner_v4,
        meta_v4,
        &plain_decision,
        &state,
        false,
        None,
        None,
    )
    .expect("plain warm");
    redirect_pool::recycle(warm);
    let (measured, allocs) = crate::test_alloc::count_allocs(|| {
        build_forwarded_frame_from_frame(
            &inner_v4,
            meta_v4,
            &plain_decision,
            &state,
            false,
            None,
            None,
        )
        .expect("plain measured")
    });
    assert_eq!(allocs, 0, "#19008: warmed plain copy-fallback must perform 0 heap allocations");
    assert_eq!(redirect_pool::len_for_test(), 0);
    redirect_pool::recycle(measured.0);
}

#[test]
fn segmented_tcp_over_gre_and_wg_warm_pool_zero_allocations_and_parity_19008() {
    let (tcp_v4, meta_v4) = build_inner_tcp_v4(2400);
    let (tcp_v6, meta_v6) = build_inner_tcp_v6(2400);

    // 1. Segmented TCP over GRE (IPv4 & IPv6).
    for &(outer_family, inner_frame, meta) in &[
        (libc::AF_INET, tcp_v4.as_slice(), meta_v4),
        (libc::AF_INET6, tcp_v6.as_slice(), meta_v6),
    ] {
        let (state, decision) = gre_forwarding_state(outer_family, 0x19008, 80, 1500, false);
        seed_poisoned_pool_and_scratch(4, 2048);

        let warm_segs = segment_forwarded_tcp_frames_from_frame(
            inner_frame,
            meta,
            &decision,
            &state,
            false,
            None,
            None,
        )
        .expect("GRE segmentation");
        let seg_count = warm_segs.len();
        assert!(seg_count >= 2 && seg_count <= 4, "expected 2..=4 segments, got {seg_count}");

        // Verify reassembled payload & clean headers from poisoned pool.
        let mut reassembled = Vec::new();
        let outer_hdr = 18 + if outer_family == libc::AF_INET { 20 } else { 40 } + 8;
        let inner_hdr = if meta.addr_family as i32 == libc::AF_INET { 40 } else { 60 };
        for (idx, (seg, commit)) in warm_segs.into_iter().enumerate() {
            assert!(commit.is_none());
            let inner = &seg[outer_hdr..];
            let tcp_flags = inner[inner_hdr - 7];
            let is_last = idx + 1 == seg_count;
            assert_eq!(tcp_flags & 0x08 != 0, is_last, "PSH only on final segment");
            reassembled.extend_from_slice(&inner[inner_hdr..]);
            redirect_pool::recycle(seg);
        }
        assert_eq!(reassembled.len(), 2400);
        assert_eq!(&reassembled[..], &inner_frame[14 + inner_hdr..]);

        // Warm measurement: pool now holds >= seg_count buffers of exact capacity.
        let (measured_segs, allocs) = crate::test_alloc::count_allocs(|| {
            segment_forwarded_tcp_frames_from_frame(
                inner_frame,
                meta,
                &decision,
                &state,
                false,
                None,
                None,
            )
            .expect("warm GRE segmentation")
        });
        assert_eq!(
            allocs, 0,
            "#19008: warmed multi-segment TCP over GRE must perform 0 heap allocations"
        );
        assert_eq!(measured_segs.len(), seg_count);
        for (seg, _) in measured_segs {
            redirect_pool::recycle(seg);
        }
    }

    // 2. Segmented TCP over WireGuard (IPv4 & IPv6).
    for &(outer_v6, inner_frame, meta) in &[
        (false, tcp_v4.as_slice(), meta_v4),
        (true, tcp_v6.as_slice(), meta_v6),
    ] {
        let (state, decision, resp_engine) = wg_forwarding_state(outer_v6, 80, 1500);
        seed_poisoned_pool_and_scratch(4, 2048);

        let warm_segs = segment_forwarded_tcp_frames_from_frame(
            inner_frame,
            meta,
            &decision,
            &state,
            false,
            None,
            None,
        )
        .expect("WG segmentation");
        let seg_count = warm_segs.len();
        assert!(seg_count >= 2 && seg_count <= 4, "expected 2..=4 WG segments, got {seg_count}");

        let wg_off = 18 + if outer_v6 { 40 } else { 20 } + 8;
        let inner_hdr = if meta.addr_family as i32 == libc::AF_INET { 40 } else { 60 };
        let mut reassembled = Vec::new();
        for (seg, commit) in warm_segs {
            assert!(commit.is_some());
            let mut plain = vec![0u8; 2048];
            let decap = resp_engine
                .try_decap(&seg[wg_off..], &mut plain)
                .expect("decrypt WG segment");
            reassembled.extend_from_slice(&plain[inner_hdr..decap.len]);
            redirect_pool::recycle(seg);
        }
        assert_eq!(reassembled.len(), 2400);
        assert_eq!(&reassembled[..], &inner_frame[14 + inner_hdr..]);

        let (measured_segs, allocs) = crate::test_alloc::count_allocs(|| {
            segment_forwarded_tcp_frames_from_frame(
                inner_frame,
                meta,
                &decision,
                &state,
                false,
                None,
                None,
            )
            .expect("warm WG segmentation")
        });
        assert_eq!(
            allocs, 0,
            "#19008: warmed multi-segment TCP over WireGuard must perform 0 heap allocations"
        );
        assert_eq!(measured_segs.len(), seg_count);
        for (seg, _) in measured_segs {
            redirect_pool::recycle(seg);
        }
    }
}

#[test]
fn tunnel_encap_failure_paths_recycle_pooled_buffers_19008() {
    let (inner_v4, meta_v4) = build_inner_udp_v4(&[0x42u8; 64], true, 0);

    // Seed one buffer in the pool; every failure below must preserve pool len == 1.
    redirect_pool::clear_for_test();
    redirect_pool::recycle(PooledBuffer::from(vec![0u8; 2048]));
    assert_eq!(redirect_pool::len_for_test(), 1);

    // 1. GRE outer MTU exceeded (pre-checkout guard).
    let (state_small_mtu, decision_gre) = gre_forwarding_state(libc::AF_INET, 0, 0, 60, false);
    assert!(
        build_forwarded_frame_from_frame(
            &inner_v4,
            meta_v4,
            &decision_gre,
            &state_small_mtu,
            false,
            None,
            None,
        )
        .is_none()
    );
    assert_eq!(redirect_pool::len_for_test(), 1, "GRE MTU drop must not leak pool buffer");

    // 2. GRE post-checkout failure (outer_family=AF_INET with IPv6 source address).
    let (mut state_bad_src, decision_gre) = gre_forwarding_state(libc::AF_INET, 0, 0, 1500, false);
    state_bad_src
        .tunnel_endpoints
        .get_mut(&TUN_ID_GRE)
        .unwrap()
        .source = IpAddr::V6(OUTER_SRC_V6);
    assert!(
        encapsulate_native_gre_frame(&inner_v4, meta_v4, &decision_gre, &state_bad_src).is_none()
    );
    assert_eq!(
        redirect_pool::len_for_test(),
        1,
        "GRE post-checkout failure must recycle Checked-out PooledBuffer"
    );

    // 3. WireGuard post-checkout NoSession failure (no installed Noise session).
    let (mut state_wg, decision_wg, _) = wg_forwarding_state(false, 0, 1500);
    let (priv_k, _) = wg_keypair();
    let (_, peer_pub) = wg_keypair();
    let no_session_engine = WgEngine::new(WgEngineConfig {
        local_private_key: priv_k.into(),
        listen_port: 51820,
        peers: vec![WgPeerConfig {
            pubkey: peer_pub,
            endpoint: Some(SocketAddr::new(IpAddr::V4(OUTER_DST_V4), 51820)),
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["10.255.192.0/24".parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });
    state_wg.wg_engines.insert(TUN_ID_WG, Arc::new(no_session_engine));
    assert!(
        build_forwarded_frame_from_frame(
            &inner_v4,
            meta_v4,
            &decision_wg,
            &state_wg,
            false,
            None,
            None,
        )
        .is_none()
    );
    assert_eq!(
        redirect_pool::len_for_test(),
        1,
        "WG NoSession failure must recycle Checked-out PooledBuffer"
    );

    // 4. Unknown tunnel endpoint kind fails closed without leaking pool buffer.
    let (mut state_unknown, decision_gre) = gre_forwarding_state(libc::AF_INET, 0, 0, 1500, false);
    state_unknown
        .tunnel_endpoints
        .get_mut(&TUN_ID_GRE)
        .unwrap()
        .kind = TunnelKind::Unknown;
    assert!(
        build_forwarded_frame_from_frame(
            &inner_v4,
            meta_v4,
            &decision_gre,
            &state_unknown,
            false,
            None,
            None,
        )
        .is_none()
    );
    assert_eq!(redirect_pool::len_for_test(), 1);
}

#[test]
fn tunnel_encap_pool_exhaustion_and_concurrent_batch_ownership_19008() {
    let (gre_state, gre_decision) = gre_forwarding_state(libc::AF_INET6, 0x42, 80, 1500, false);
    let (wg_state, wg_decision, wg_resp) = wg_forwarding_state(false, 80, 1500);

    // Empty / exhausted pool: build 16 GRE and 16 WG frames simultaneously
    // without recycling in between, proving graceful allocation fallback and
    // zero cross-frame aliasing across a concurrent batch.
    redirect_pool::clear_for_test();
    assert_eq!(redirect_pool::len_for_test(), 0);

    let mut gre_batch: Vec<(u8, PooledBuffer)> = Vec::with_capacity(16);
    let mut wg_batch: Vec<(u8, PooledBuffer)> = Vec::with_capacity(16);
    for idx in 0u8..16 {
        let payload = [idx.wrapping_mul(17).wrapping_add(3); 48];
        let (inner, meta) = build_inner_udp_v4(&payload, true, 0);
        let (gre_frame, _) = build_forwarded_frame_from_frame(
            &inner,
            meta,
            &gre_decision,
            &gre_state,
            false,
            None,
            None,
        )
        .expect("GRE batch frame");
        gre_batch.push((idx, gre_frame));

        let (wg_frame, _) = build_forwarded_frame_from_frame(
            &inner,
            meta,
            &wg_decision,
            &wg_state,
            false,
            None,
            None,
        )
        .expect("WG batch frame");
        wg_batch.push((idx, wg_frame));
    }

    // Verify every in-flight frame in the batch still carries its own distinct payload.
    let gre_payload_off = 18 + 40 + 8 + 28;
    for (idx, frame) in gre_batch {
        let expected = [idx.wrapping_mul(17).wrapping_add(3); 48];
        assert_eq!(&frame[gre_payload_off..gre_payload_off + 48], &expected);
        redirect_pool::recycle(frame);
    }
    let wg_off = 18 + 20 + 8;
    for (idx, frame) in wg_batch {
        let expected = [idx.wrapping_mul(17).wrapping_add(3); 48];
        let mut plain = vec![0u8; 512];
        let decap = wg_resp
            .try_decap(&frame[wg_off..], &mut plain)
            .expect("decrypt batch WG frame");
        assert_eq!(&plain[28..28 + 48], &expected, "batch WG idx {idx} corrupted (len={})", decap.len);
        redirect_pool::recycle(frame);
    }

    // Over-cap recycle stays strictly bounded by MAX_POOLED_BUFFERS.
    redirect_pool::clear_for_test();
    let cap = redirect_pool::max_pooled_buffers_for_test();
    for _ in 0..(cap + 64) {
        redirect_pool::recycle(PooledBuffer::from(vec![0u8; 128]));
    }
    assert_eq!(redirect_pool::len_for_test(), cap);
    redirect_pool::clear_for_test();
}

#[test]
fn tunnel_encap_cross_worker_recycle_and_drop_safety_19008() {
    let payload = b"cross-worker-handoff-19008-payload-bytes";
    let (inner_v4, meta_v4) = build_inner_udp_v4(payload, true, 0);
    let (gre_state, gre_decision) = gre_forwarding_state(libc::AF_INET6, 0x99, 80, 1500, false);
    let (wg_state, wg_decision, wg_resp) = wg_forwarding_state(false, 80, 1500);

    // Check out and build on worker thread A.
    redirect_pool::clear_for_test();
    let (gre_for_recycle, _) = build_forwarded_frame_from_frame(
        &inner_v4,
        meta_v4,
        &gre_decision,
        &gre_state,
        false,
        None,
        None,
    )
    .expect("thread A GRE");
    let (wg_for_drop, _) = build_forwarded_frame_from_frame(
        &inner_v4,
        meta_v4,
        &wg_decision,
        &wg_state,
        false,
        None,
        None,
    )
    .expect("thread A WG");
    let expected_gre_bytes = gre_for_recycle.buf.clone();

    // Move owned PooledBuffers to worker thread B:
    //   - Verify bytes survived thread migration intact.
    //   - Drop `wg_for_drop` directly on thread B (cross-worker drop safety).
    //   - Recycle `gre_for_recycle` into thread B's pool and prove thread B's
    //     direct `encapsulate_native_gre_frame` immediately reuses it with
    //     0 allocations and 0 growth zero-fills.
    let inner_clone = inner_v4.clone();
    let handle = std::thread::spawn(move || {
        assert_eq!(gre_for_recycle.as_slice(), expected_gre_bytes.as_slice());
        let mut plain = vec![0u8; 512];
        let decap = wg_resp
            .try_decap(&wg_for_drop[18 + 20 + 8..], &mut plain)
            .expect("decrypt migrated WG buffer on thread B");
        assert_eq!(&plain[28..28 + payload.len()], payload);
        assert!(decap.len >= 28 + payload.len());
        drop(wg_for_drop);

        assert_eq!(redirect_pool::len_for_test(), 0);
        redirect_pool::recycle(gre_for_recycle);
        assert_eq!(redirect_pool::len_for_test(), 1);
        let fills_before = redirect_pool::growth_zerofills_for_test();

        let (reused, allocs) = crate::test_alloc::count_allocs(|| {
            encapsulate_native_gre_frame(&inner_clone, meta_v4, &gre_decision, &gre_state)
                .expect("thread B GRE reuse")
        });
        assert_eq!(
            allocs, 0,
            "#19008: thread B must reuse migrated PooledBuffer with 0 heap allocations"
        );
        assert_eq!(
            redirect_pool::growth_zerofills_for_test(),
            fills_before,
            "migrated initialized extent must avoid growth zero-fill on thread B"
        );
        assert_eq!(redirect_pool::len_for_test(), 0);
        redirect_pool::recycle(reused);
    });
    handle.join().expect("worker thread B must complete cleanly");
}

#[test]
fn ephemeral_build_buf_reentrancy_panic_recovery_and_cap_19008() {
    redirect_pool::clear_for_test();
    assert_eq!(redirect_pool::ephemeral_scratch_cap_for_test(), 0);

    // 1. Nested / re-entrant calls must not double-borrow-panic or alias.
    redirect_pool::with_ephemeral_build_buf(128, |outer| {
        outer.fill(0xAA);
        redirect_pool::with_ephemeral_build_buf(64, |inner| {
            inner.fill(0xBB);
            assert!(inner.iter().all(|&b| b == 0xBB));
        });
        assert!(
            outer.iter().all(|&b| b == 0xAA),
            "nested ephemeral scratch must not alias or clobber outer slice"
        );
    });
    assert!(
        redirect_pool::ephemeral_scratch_cap_for_test() >= 4096,
        "steady-size ephemeral scratch should remain retained after nested call"
    );

    // 2. Panic inside closure must unwind cleanly via EphemeralGuard and
    //    restore the scratch buffer for zero-allocation reuse afterward.
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        redirect_pool::with_ephemeral_build_buf(256, |buf| {
            buf.fill(0xCC);
            panic!("simulated build panic");
        });
    }));
    assert!(panicked.is_err(), "catch_unwind must observe the simulated panic");
    let (sum, allocs) = crate::test_alloc::count_allocs(|| {
        redirect_pool::with_ephemeral_build_buf(256, |buf| {
            buf.fill(0x11);
            buf.len()
        })
    });
    assert_eq!(sum, 256);
    assert_eq!(
        allocs, 0,
        "ephemeral scratch restored by Drop guard must be reused with 0 allocations"
    );

    // 3. Growth past initial 4096 B capacity (still <= 16 KiB cap) must reset
    //    `initialized` and explicitly zero-initialize every byte before
    //    `set_len(len)`, then retain the grown buffer.
    let grown_len = 8192usize;
    redirect_pool::with_ephemeral_build_buf(grown_len, |buf| {
        assert_eq!(buf.len(), grown_len);
        assert!(
            buf.iter().all(|&b| b == 0),
            "grown ephemeral scratch must be fully zero-initialized after reallocation"
        );
        buf.fill(0x5A);
    });
    assert!(
        redirect_pool::ephemeral_scratch_cap_for_test() >= grown_len
            && redirect_pool::ephemeral_scratch_cap_for_test() <= 16 * 1024
    );

    // 4. Outlier > MAX_EPHEMERAL_SCRATCH_CAP (16 KiB) must still succeed and
    //    present an initialized zero slice, then DROP on exit rather than
    //    pinning > 16 KiB in TLS.
    redirect_pool::clear_for_test();
    let oversized_len = 20 * 1024;
    redirect_pool::with_ephemeral_build_buf(oversized_len, |buf| {
        assert_eq!(buf.len(), oversized_len);
        assert!(buf.iter().all(|&b| b == 0));
    });
    assert_eq!(
        redirect_pool::ephemeral_scratch_cap_for_test(),
        0,
        "oversized > 16 KiB ephemeral scratch must be dropped rather than retained"
    );
}
