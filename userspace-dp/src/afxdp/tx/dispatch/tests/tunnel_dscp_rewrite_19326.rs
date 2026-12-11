//! #19326: Filter/policer `then dscp` (and CoS rewrite) must rewrite the INNER
//! IP header BEFORE GRE / WireGuard encapsulation so the remark or bleach
//! survives decapsulation at the remote peer, WireGuard AEAD authenticates the
//! remarked inner packet, and both GRE and WireGuard uniform-model (#2303)
//! encapsulators copy the remarked DSCP (with preserved ECN) onto the outer
//! header.
//!
//! Every test in this module is fail-on-revert: before #19326, DSCP rewriting
//! ran only post-encap on the outer IP header, leaving the inner IP header
//! carrying the sender's original DSCP (EF=46) and breaking uniform-model
//! outer==inner parity.

use super::*;
use crate::afxdp::cos::queue_service::{
    drain_exact_local_fifo_items_to_scratch, ExactCoSScratchBuild,
};
use crate::afxdp::forward_request::build_live_forward_request_from_frame_with_dynamic;
use crate::afxdp::forwarding_build::build_forwarding_state;
use crate::afxdp::frame::checksum16;
use crate::afxdp::test_fixtures::{native_gre_snapshot, wg_outer_mtu_snapshot};
use crate::afxdp::tunnel::build_local_origin_tunnel_tx_request;
use crate::afxdp::types::{CoSPendingTxItem, ExactLocalScratchTxRequest};
use crate::afxdp::wg::session::{SessionRole, WgSession};
use crate::afxdp::wg::{WgEngine, WgEngineConfig, WgPeerConfig};
use crate::ip_proto::{PROTO_GRE, PROTO_TCP, PROTO_UDP};
use crate::{
    ClassOfServiceSnapshot, CoSDSCPRewriteRuleEntrySnapshot, CoSDSCPRewriteRuleSnapshot,
    CoSForwardingClassSnapshot, CoSSchedulerMapEntrySnapshot, CoSSchedulerMapSnapshot,
    CoSSchedulerSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceAddressSnapshot,
    InterfaceSnapshot, NeighborSnapshot, RouteSnapshot,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const INGRESS_IFINDEX: i32 = 11;
const GRE_IFINDEX: i32 = 362;
const WG_IFINDEX: i32 = 400;
const UNDERLAY_BIND_IFINDEX: i32 = 6;
const EF_DSCP: u8 = 46;
const AF31_DSCP: u8 = 26;
const BE_DSCP: u8 = 0;
const ECN_ECT0: u8 = 0b10;
const ECN_ECT1: u8 = 0b01;
const V6_FLOW_LABEL: u32 = 0x5a3c1;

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

fn established_wg_pair(peer_ep: SocketAddr, allowed: &[&str]) -> (WgEngine, WgEngine) {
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
            allowed_ips: allowed.iter().map(|s| s.parse().unwrap()).collect(),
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
    init_engine
        .install_session(
            &resp_pub,
            Arc::new(WgSession::new_with_role(
                init_xport,
                0xaaaa_1932u32,
                0xbbbb_1932u32,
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
                0xbbbb_1932u32,
                0xaaaa_1932u32,
                init_pub,
                SessionRole::Responder,
                now,
            )),
        )
        .unwrap();
    (init_engine, resp_engine)
}

fn build_ipv4_udp_frame_with_tos(
    src: [u8; 4],
    dst: [u8; 4],
    dscp: u8,
    ecn: u8,
    payload_len: usize,
) -> Vec<u8> {
    let total_len = (20 + 8 + payload_len) as u16;
    let mut frame = Vec::with_capacity(14 + total_len as usize);
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x00, 0x25, 0x90, 0x12, 0x34, 0x56]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l3 = frame.len();
    frame.push(0x45);
    frame.push(((dscp & 0x3f) << 2) | (ecn & 0x03));
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&0x1932u16.to_be_bytes());
    frame.extend_from_slice(&0x4000u16.to_be_bytes());
    frame.push(64);
    frame.push(PROTO_UDP);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);
    let csum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&40000u16.to_be_bytes());
    frame.extend_from_slice(&50000u16.to_be_bytes());
    frame.extend_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.resize(14 + total_len as usize, 0x5a);
    frame
}

fn build_ipv4_tcp_frame_with_tos(
    src: [u8; 4],
    dst: [u8; 4],
    dscp: u8,
    ecn: u8,
    payload_len: usize,
) -> Vec<u8> {
    let total_len = (20 + 20 + payload_len) as u16;
    let mut frame = Vec::with_capacity(14 + total_len as usize);
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x00, 0x25, 0x90, 0x12, 0x34, 0x56]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l3 = frame.len();
    frame.push(0x45);
    frame.push(((dscp & 0x3f) << 2) | (ecn & 0x03));
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&0x2233u16.to_be_bytes());
    frame.extend_from_slice(&0x4000u16.to_be_bytes());
    frame.push(64);
    frame.push(PROTO_TCP);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);
    let csum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&csum.to_be_bytes());
    let l4 = frame.len();
    frame.extend_from_slice(&44321u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&1000u32.to_be_bytes());
    frame.extend_from_slice(&2000u32.to_be_bytes());
    frame.push(0x50); // data offset 20
    frame.push(0x18); // PSH | ACK
    frame.extend_from_slice(&65535u16.to_be_bytes());
    frame.extend_from_slice(&[0, 0]); // csum
    frame.extend_from_slice(&[0, 0]); // urgent
    frame.resize(14 + total_len as usize, 0x3c);
    let tcp_csum = crate::afxdp::frame::checksum16_ipv4(
        Ipv4Addr::from(src),
        Ipv4Addr::from(dst),
        PROTO_TCP,
        &frame[l4..],
    );
    frame[l4 + 16..l4 + 18].copy_from_slice(&tcp_csum.to_be_bytes());
    frame
}

fn build_ipv6_udp_frame_with_tc(
    src: [u8; 16],
    dst: [u8; 16],
    dscp: u8,
    ecn: u8,
    flow_label: u32,
    payload_len: usize,
) -> Vec<u8> {
    let udp_len = (8 + payload_len) as u16;
    let l3_len = 40 + udp_len as usize;
    let mut frame = Vec::with_capacity(14 + l3_len);
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x00, 0x25, 0x90, 0x12, 0x34, 0x56]);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    let tc = ((dscp & 0x3f) << 2) | (ecn & 0x03);
    let first_word = (6u32 << 28) | ((tc as u32) << 20) | (flow_label & 0x000f_ffff);
    frame.extend_from_slice(&first_word.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.push(PROTO_UDP);
    frame.push(64);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);
    let l4 = frame.len();
    frame.extend_from_slice(&40000u16.to_be_bytes());
    frame.extend_from_slice(&50000u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.resize(14 + l3_len, 0x77);
    let csum = crate::afxdp::frame::checksum16_ipv6(
        Ipv6Addr::from(src),
        Ipv6Addr::from(dst),
        PROTO_UDP,
        &frame[l4..],
    );
    let csum = if csum == 0 { u16::MAX } else { csum };
    frame[l4 + 6..l4 + 8].copy_from_slice(&csum.to_be_bytes());
    frame
}

fn meta_for_frame(frame: &[u8], ingress_ifindex: u32) -> UserspaceDpMeta {
    let l3 = 14usize;
    let version = frame[l3] >> 4;
    let (addr_family, l4_offset, protocol, dscp, flow_src_addr, flow_dst_addr) = match version {
        4 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[..4].copy_from_slice(&frame[l3 + 12..l3 + 16]);
            dst[..4].copy_from_slice(&frame[l3 + 16..l3 + 20]);
            (
                libc::AF_INET as u8,
                (l3 + 20) as u16,
                frame[l3 + 9],
                frame[l3 + 1] >> 2,
                src,
                dst,
            )
        }
        6 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&frame[l3 + 8..l3 + 24]);
            dst.copy_from_slice(&frame[l3 + 24..l3 + 40]);
            let tc = ((frame[l3] & 0x0f) << 4) | (frame[l3 + 1] >> 4);
            (
                libc::AF_INET6 as u8,
                (l3 + 40) as u16,
                frame[l3 + 6],
                tc >> 2,
                src,
                dst,
            )
        }
        _ => panic!("unexpected IP version {version}"),
    };
    let src_port = u16::from_be_bytes([frame[l4_offset as usize], frame[l4_offset as usize + 1]]);
    let dst_port =
        u16::from_be_bytes([frame[l4_offset as usize + 2], frame[l4_offset as usize + 3]]);
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex,
        l3_offset: l3 as u16,
        l4_offset,
        payload_offset: l4_offset + 8,
        pkt_len: frame.len() as u16,
        addr_family,
        protocol,
        dscp,
        flow_src_port: src_port,
        flow_dst_port: dst_port,
        flow_src_addr,
        flow_dst_addr,
        ..UserspaceDpMeta::default()
    }
}

fn flow_from_meta(meta: UserspaceDpMeta) -> SessionFlow {
    let (src_ip, dst_ip) = if meta.addr_family as i32 == libc::AF_INET {
        (
            IpAddr::V4(Ipv4Addr::from([
                meta.flow_src_addr[0],
                meta.flow_src_addr[1],
                meta.flow_src_addr[2],
                meta.flow_src_addr[3],
            ])),
            IpAddr::V4(Ipv4Addr::from([
                meta.flow_dst_addr[0],
                meta.flow_dst_addr[1],
                meta.flow_dst_addr[2],
                meta.flow_dst_addr[3],
            ])),
        )
    } else {
        (
            IpAddr::V6(Ipv6Addr::from(meta.flow_src_addr)),
            IpAddr::V6(Ipv6Addr::from(meta.flow_dst_addr)),
        )
    };
    SessionFlow {
        src_ip,
        dst_ip,
        forward_key: SessionKey {
            addr_family: meta.addr_family,
            protocol: meta.protocol,
            src_ip,
            dst_ip,
            src_port: meta.flow_src_port,
            dst_port: meta.flow_dst_port,
            routing_domain: 0,
            discriminator: crate::session::TunnelDiscriminator::None,
        },
    }
}

fn ipv4_dscp_ecn_csum(ip: &[u8]) -> (u8, u8, u16) {
    assert_eq!(ip[0] >> 4, 4, "expected IPv4 header");
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let tos = ip[1];
    let csum_verify = checksum16(&ip[..ihl]);
    (tos >> 2, tos & 0x03, csum_verify)
}

fn ipv6_dscp_ecn_flow_label(ip: &[u8]) -> (u8, u8, u32) {
    assert_eq!(ip[0] >> 4, 6, "expected IPv6 header");
    let word = u32::from_be_bytes([ip[0], ip[1], ip[2], ip[3]]);
    let tc = ((word >> 20) & 0xff) as u8;
    let flow_label = word & 0x000f_ffff;
    (tc >> 2, tc & 0x03, flow_label)
}

/// Extract `(outer_ip, inner_ip)` slices from a native GRE Ethernet frame.
fn split_gre_frame(frame: &[u8]) -> (&[u8], &[u8]) {
    let outer_l3 = frame_l3_offset(frame).expect("outer L3 offset");
    let outer_ip = &frame[outer_l3..];
    let (outer_hdr_len, proto) = match outer_ip[0] >> 4 {
        4 => ((((outer_ip[0] & 0x0f) as usize) * 4), outer_ip[9]),
        6 => (40usize, outer_ip[6]),
        v => panic!("unexpected outer IP version {v}"),
    };
    assert_eq!(proto, PROTO_GRE, "expected GRE outer protocol");
    let gre = &outer_ip[outer_hdr_len..];
    let flags = u16::from_be_bytes([gre[0], gre[1]]);
    let gre_len = 4 + if (flags & 0x2000) != 0 { 4 } else { 0 };
    (&outer_ip[..outer_hdr_len], &gre[gre_len..])
}

/// Extract `(outer_ip, decrypted_inner_ip)` from a WireGuard Ethernet frame using
/// the peer responder's `WgEngine`.
fn split_and_decrypt_wg_frame(frame: &[u8], peer_engine: &WgEngine) -> (Vec<u8>, Vec<u8>) {
    let outer_l3 = frame_l3_offset(frame).expect("outer L3 offset");
    let outer_ip = &frame[outer_l3..];
    let (outer_hdr_len, proto) = match outer_ip[0] >> 4 {
        4 => ((((outer_ip[0] & 0x0f) as usize) * 4), outer_ip[9]),
        6 => (40usize, outer_ip[6]),
        v => panic!("unexpected outer IP version {v}"),
    };
    assert_eq!(proto, PROTO_UDP, "expected UDP outer protocol for WireGuard");
    let udp = &outer_ip[outer_hdr_len..];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if outer_ip[0] >> 4 == 6 {
        let src = Ipv6Addr::from(<[u8; 16]>::try_from(&outer_ip[8..24]).unwrap());
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&outer_ip[24..40]).unwrap());
        let verify = crate::afxdp::frame::checksum16_ipv6(src, dst, PROTO_UDP, &udp[..udp_len]);
        assert_eq!(verify, 0, "outer IPv6 UDP checksum must verify");
    }
    let wg_record = &udp[8..udp_len];
    let mut plaintext = vec![0u8; wg_record.len()];
    let outcome = peer_engine
        .try_decap(wg_record, &mut plaintext)
        .expect("peer WireGuard AEAD decrypt must succeed");
    plaintext.truncate(outcome.len);
    (outer_ip[..outer_hdr_len].to_vec(), plaintext)
}

fn gre_snapshot_with_outer(outer_v4: bool, outer_mtu: usize) -> ConfigSnapshot {
    let mut snap = native_gre_snapshot(true);
    // Add a LAN ingress interface (ifindex 11) so input firewall filters attach cleanly.
    snap.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/1.0".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: INGRESS_IFINDEX,
        mtu: 1500,
        hardware_addr: "02:bf:72:00:11:01".to_string(),
        addresses: vec![
            InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "10.0.61.1/24".to_string(),
                ..Default::default()
            },
            InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8:61::1/64".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    if let Some(reth) = snap.interfaces.iter_mut().find(|i| i.ifindex == 12) {
        reth.mtu = outer_mtu as i32;
        if outer_v4 {
            reth.addresses = vec![InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.80.8/24".to_string(),
                ..Default::default()
            }];
        }
    }
    if outer_v4 {
        let ep = &mut snap.tunnel_endpoints[0];
        ep.outer_family = "inet".to_string();
        ep.source = "172.16.80.8".to_string();
        ep.destination = "198.51.100.7".to_string();
        ep.transport_table = "inet.0".to_string();
        ep.clear_dont_fragment_bit = true;
        snap.routes.push(RouteSnapshot {
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "198.51.100.0/24".to_string(),
            next_hops: vec!["172.16.80.1@reth0.80".to_string()],
            ..Default::default()
        });
        snap.neighbors = vec![NeighborSnapshot {
            interface: "ge-0-0-2.80".to_string(),
            ifindex: 12,
            family: "inet".to_string(),
            ip: "172.16.80.1".to_string(),
            mac: "00:11:22:33:44:55".to_string(),
            state: "reachable".to_string(),
            router: true,
            ..Default::default()
        }];
    }
    snap
}

fn gre_decision(outer_v4: bool) -> SessionDecision {
    let _ = outer_v4;
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: GRE_IFINDEX,
            tx_ifindex: UNDERLAY_BIND_IFINDEX,
            tunnel_endpoint_id: 1,
            next_hop: None,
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
    }
}

fn wg_forwarding_with_outer(
    outer_v6: bool,
    outer_mtu: usize,
    mutate_snapshot: impl FnOnce(&mut ConfigSnapshot),
) -> (ForwardingState, WgEngine) {
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/1.0".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: INGRESS_IFINDEX,
        mtu: 1500,
        hardware_addr: "02:bf:72:00:11:01".to_string(),
        ..Default::default()
    });
    if let Some(reth) = snap.interfaces.iter_mut().find(|i| i.ifindex == 12) {
        reth.mtu = outer_mtu as i32;
        if outer_v6 {
            reth.addresses = vec![InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:559:8585:80::8/64".to_string(),
                ..Default::default()
            }];
        }
    }
    let peer_ep: SocketAddr = if outer_v6 {
        "[2602:ffd3:0:2::7]:51820".parse().unwrap()
    } else {
        "203.0.113.7:51820".parse().unwrap()
    };
    if outer_v6 {
        let ep = &mut snap.tunnel_endpoints[0];
        ep.outer_family = "inet6".to_string();
        ep.source = "2001:559:8585:80::8".to_string();
        ep.destination = "2602:ffd3:0:2::7".to_string();
        ep.transport_table = "inet6.0".to_string();
        ep.wg_peers[0].wg_endpoint = "[2602:ffd3:0:2::7]:51820".to_string();
        snap.routes = vec![RouteSnapshot {
            table: "inet6.0".to_string(),
            family: "inet6".to_string(),
            destination: "2602:ffd3:0:2::/64".to_string(),
            next_hops: vec!["2001:559:8585:80::1@reth0.80".to_string()],
            ..Default::default()
        }];
        snap.neighbors = vec![NeighborSnapshot {
            interface: "ge-0-0-2.80".to_string(),
            ifindex: 12,
            family: "inet6".to_string(),
            ip: "2001:559:8585:80::1".to_string(),
            mac: "00:11:22:33:44:55".to_string(),
            state: "reachable".to_string(),
            router: true,
            ..Default::default()
        }];
    } else {
        snap.neighbors = vec![NeighborSnapshot {
            interface: "ge-0-0-2.80".to_string(),
            ifindex: 12,
            family: "inet".to_string(),
            ip: "172.16.80.1".to_string(),
            mac: "00:11:22:33:44:55".to_string(),
            state: "reachable".to_string(),
            router: true,
            ..Default::default()
        }];
    }
    mutate_snapshot(&mut snap);
    let mut forwarding = build_forwarding_state(&snap);
    let (init_engine, peer_engine) = established_wg_pair(peer_ep, &["10.123.0.0/24", "2001:db8:2::/64"]);
    forwarding.wg_engines.insert(1, Arc::new(init_engine));
    (forwarding, peer_engine)
}

fn wg_decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: WG_IFINDEX,
            tx_ifindex: UNDERLAY_BIND_IFINDEX,
            tunnel_endpoint_id: 1,
            next_hop: None,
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
    }
}

fn dispatch_single_request(
    forwarding: &ForwardingState,
    source_frame: &[u8],
    request: PendingForwardRequest,
) -> Vec<TxRequest> {
    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, INGRESS_IFINDEX, 0),
        BindingWorker::new_for_mirror_test(1, 0, UNDERLAY_BIND_IFINDEX, 0),
    ];
    unsafe {
        bindings[0]
            .umem
            .area()
            .slice_mut_unchecked(0, source_frame.len())
    }
    .expect("ingress UMEM slice")
    .copy_from_slice(source_frame);

    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut pending = vec![request];
    let mut post_recycles = Vec::new();
    let ingress_ident = bindings[0].identity();
    let ingress_live = &*bindings[0].live as *const BindingLiveState;
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = BTreeMap::new();
    let mut dbg = DebugPollCounters::default();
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
        forwarding,
        None,
        &ingress_ident,
        unsafe { &*ingress_live },
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        &mut BatchCounters::default(),
        0,
        &worker_commands_by_id,
    );

    bindings[1]
        .tx_pipeline
        .pending_tx_local
        .drain(..)
        .collect()
}

fn build_request_via_filter(
    forwarding: &ForwardingState,
    source_frame: &[u8],
    decision: &SessionDecision,
) -> PendingForwardRequest {
    let bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, INGRESS_IFINDEX, 0),
        BindingWorker::new_for_mirror_test(1, 0, UNDERLAY_BIND_IFINDEX, 0),
    ];
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let ident = bindings[0].identity();
    let meta = meta_for_frame(source_frame, INGRESS_IFINDEX as u32);
    let flow = flow_from_meta(meta);
    let desc = XdpDesc {
        addr: 0,
        len: source_frame.len() as u32,
        options: 0,
    };
    build_live_forward_request_from_frame_with_dynamic(
        &lookup,
        0,
        &ident,
        desc,
        source_frame,
        meta,
        decision,
        forwarding,
        Some(&flow),
        Some(TEST_WAN_ZONE_ID),
        false,
        1_000_000,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("forward request must be admitted")
}

/// Drive EF-marked IPv4 and IPv6 traffic through an input filter `then dscp be`
/// into native GRE endpoints across all four inner/outer family combinations
/// (IPv4-in-IPv4, IPv6-in-IPv4, IPv4-in-IPv6, IPv6-in-IPv6).
/// Both inner and outer DSCP must be bleached to 0 (BE), ECN preserved, inner
/// IPv4 checksum valid, and inner IPv6 flow label preserved.
#[test]
fn gre_input_filter_bleach_rewrites_inner_and_outer_all_four_families_19326() {
    for outer_v4 in [true, false] {
        let mut snap = gre_snapshot_with_outer(outer_v4, 1500);
        if let Some(lan) = snap.interfaces.iter_mut().find(|i| i.ifindex == INGRESS_IFINDEX) {
            lan.filter_input_v4 = "bleach-v4".to_string();
            lan.filter_input_v6 = "bleach-v6".to_string();
        }
        snap.filters.push(FirewallFilterSnapshot {
            name: "bleach-v4".to_string(),
            family: "inet".to_string(),
            terms: vec![FirewallTermSnapshot {
                name: "bleach-ef".to_string(),
                dscp_values: vec![EF_DSCP],
                action: "accept".to_string(),
                dscp_rewrite: Some(BE_DSCP),
                ..Default::default()
            }],
            ..Default::default()
        });
        snap.filters.push(FirewallFilterSnapshot {
            name: "bleach-v6".to_string(),
            family: "inet6".to_string(),
            terms: vec![FirewallTermSnapshot {
                name: "bleach-ef".to_string(),
                dscp_values: vec![EF_DSCP],
                action: "accept".to_string(),
                dscp_rewrite: Some(BE_DSCP),
                ..Default::default()
            }],
            ..Default::default()
        });
        let forwarding = build_forwarding_state(&snap);
        let decision = gre_decision(outer_v4);

        // IPv4 inner (EF=46, ECN=ECT(0))
        let v4_frame =
            build_ipv4_udp_frame_with_tos([10, 0, 61, 10], [10, 255, 192, 41], EF_DSCP, ECN_ECT0, 32);
        let req_v4 = build_request_via_filter(&forwarding, &v4_frame, &decision);
        assert_eq!(req_v4.dscp_rewrite, Some(BE_DSCP));
        let tx_v4 = dispatch_single_request(&forwarding, &v4_frame, req_v4);
        assert_eq!(tx_v4.len(), 1);
        let (outer_ip, inner_ip) = split_gre_frame(&tx_v4[0].bytes);
        let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(inner_ip);
        assert_eq!(
            inner_dscp, BE_DSCP,
            "GRE (outer_v4={outer_v4}) inner IPv4 DSCP must be bleached to BE before encap"
        );
        assert_eq!(inner_ecn, ECN_ECT0, "GRE inner IPv4 ECN must be preserved");
        assert_eq!(inner_csum, 0, "GRE inner IPv4 header checksum must verify");
        if outer_v4 {
            let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(outer_ip);
            assert_eq!(outer_dscp, BE_DSCP, "GRE outer IPv4 DSCP must match inner BE");
            assert_eq!(outer_ecn, ECN_ECT0, "GRE outer IPv4 ECN must copy inner");
            assert_eq!(outer_csum, 0, "GRE outer IPv4 checksum must verify");
        } else {
            let (outer_dscp, outer_ecn, _) = ipv6_dscp_ecn_flow_label(outer_ip);
            assert_eq!(outer_dscp, BE_DSCP, "GRE outer IPv6 DSCP must match inner BE");
            assert_eq!(outer_ecn, ECN_ECT0, "GRE outer IPv6 ECN must copy inner");
        }

        // IPv6 inner (EF=46, ECN=ECT(1), flow label=0x5a3c1)
        let v6_src = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let v6_dst = [0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        let v6_frame =
            build_ipv6_udp_frame_with_tc(v6_src, v6_dst, EF_DSCP, ECN_ECT1, V6_FLOW_LABEL, 32);
        let req_v6 = build_request_via_filter(&forwarding, &v6_frame, &decision);
        assert_eq!(req_v6.dscp_rewrite, Some(BE_DSCP));
        let tx_v6 = dispatch_single_request(&forwarding, &v6_frame, req_v6);
        assert_eq!(tx_v6.len(), 1);
        let (outer_ip, inner_ip) = split_gre_frame(&tx_v6[0].bytes);
        let (inner_dscp, inner_ecn, inner_fl) = ipv6_dscp_ecn_flow_label(inner_ip);
        assert_eq!(
            inner_dscp, BE_DSCP,
            "GRE (outer_v4={outer_v4}) inner IPv6 DSCP must be bleached to BE before encap"
        );
        assert_eq!(inner_ecn, ECN_ECT1, "GRE inner IPv6 ECN must be preserved");
        assert_eq!(inner_fl, V6_FLOW_LABEL, "GRE inner IPv6 flow label must be preserved");
        if outer_v4 {
            let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(outer_ip);
            assert_eq!(outer_dscp, BE_DSCP, "GRE outer IPv4 DSCP must match inner BE");
            assert_eq!(outer_ecn, ECN_ECT1, "GRE outer IPv4 ECN must copy inner");
            assert_eq!(outer_csum, 0, "GRE outer IPv4 checksum must verify");
        } else {
            let (outer_dscp, outer_ecn, _) = ipv6_dscp_ecn_flow_label(outer_ip);
            assert_eq!(outer_dscp, BE_DSCP, "GRE outer IPv6 DSCP must match inner BE");
            assert_eq!(outer_ecn, ECN_ECT1, "GRE outer IPv6 ECN must copy inner");
        }
    }
}

/// CoS `rewrite-rules dscp` bound to the GRE logical unit must also rewrite
/// inner + outer DSCP uniformly (and survive CoS-queued drain).
#[test]
fn gre_cos_rewrite_rule_and_drain_rewrites_inner_and_outer_19326() {
    let mut snap = gre_snapshot_with_outer(true, 1500);
    if let Some(gre_iface) = snap.interfaces.iter_mut().find(|i| i.ifindex == GRE_IFINDEX) {
        gre_iface.cos_shaping_rate_bytes_per_sec = 10_000_000;
        gre_iface.cos_shaping_burst_bytes = 256_000;
        gre_iface.cos_scheduler_map = "tun-map".to_string();
        gre_iface.cos_dscp_rewrite_rule = "tun-rw".to_string();
    }
    snap.class_of_service = Some(ClassOfServiceSnapshot {
        forwarding_classes: vec![CoSForwardingClassSnapshot {
            name: "best-effort".to_string(),
            queue: 0,
        }],
        schedulers: vec![CoSSchedulerSnapshot {
            name: "be-sched".to_string(),
            priority: "low".to_string(),
            ..Default::default()
        }],
        scheduler_maps: vec![CoSSchedulerMapSnapshot {
            name: "tun-map".to_string(),
            entries: vec![CoSSchedulerMapEntrySnapshot {
                forwarding_class: "best-effort".to_string(),
                scheduler: "be-sched".to_string(),
            }],
        }],
        dscp_rewrite_rules: vec![CoSDSCPRewriteRuleSnapshot {
            name: "tun-rw".to_string(),
            entries: vec![CoSDSCPRewriteRuleEntrySnapshot {
                forwarding_class: "best-effort".to_string(),
                loss_priority: "low".to_string(),
                dscp_value: AF31_DSCP,
            }],
        }],
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snap);
    let decision = gre_decision(true);
    let v4_frame =
        build_ipv4_udp_frame_with_tos([10, 0, 61, 10], [10, 255, 192, 41], EF_DSCP, ECN_ECT0, 24);
    let req = build_request_via_filter(&forwarding, &v4_frame, &decision);
    assert_eq!(req.dscp_rewrite, Some(AF31_DSCP));
    let mut tx_reqs = dispatch_single_request(&forwarding, &v4_frame, req);
    assert_eq!(tx_reqs.len(), 1);
    let tx_req = tx_reqs.remove(0);

    // Also run the emitted TxRequest through the CoS FIFO drain path to prove
    // drain-time handling preserves both inner and outer remarked DSCP.
    let worker = BindingWorker::new_for_mirror_test(1, 0, UNDERLAY_BIND_IFINDEX, 0);
    let cos_iface = forwarding
        .cos
        .interfaces
        .get(&GRE_IFINDEX)
        .expect("GRE CoS interface config");
    let mut rt = crate::afxdp::cos::builders::build_cos_interface_runtime(cos_iface, 0);
    let queue = &mut rt.queues[0];
    queue.hot.items.push_back(CoSPendingTxItem::Local(tx_req));
    let mut free_tx = VecDeque::from([0u64]);
    let mut scratch: Vec<ExactLocalScratchTxRequest> = Vec::new();
    let res = drain_exact_local_fifo_items_to_scratch(
        queue,
        &mut free_tx,
        &mut scratch,
        worker.umem.area(),
        65536,
        65536,
    );
    assert!(matches!(res, ExactCoSScratchBuild::Ready));
    assert_eq!(scratch.len(), 1);
    let wire = worker
        .umem
        .area()
        .slice(scratch[0].offset as usize, scratch[0].len as usize)
        .expect("drained wire slice");
    let (outer_ip, inner_ip) = split_gre_frame(wire);
    let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(inner_ip);
    let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(outer_ip);
    assert_eq!(inner_dscp, AF31_DSCP, "GRE inner DSCP must carry CoS rewrite AF31");
    assert_eq!(inner_ecn, ECN_ECT0);
    assert_eq!(inner_csum, 0);
    assert_eq!(outer_dscp, AF31_DSCP, "GRE outer DSCP must match CoS rewrite AF31");
    assert_eq!(outer_ecn, ECN_ECT0);
    assert_eq!(outer_csum, 0);
}

/// Drive EF-marked IPv4 and IPv6 traffic through an input filter `then dscp be`
/// into native WireGuard endpoints (IPv4 outer AND IPv6 outer). Peer AEAD
/// decryption must succeed and reveal inner DSCP==0 with preserved ECN, valid
/// inner IPv4 checksum / preserved inner IPv6 flow label, and outer DSCP==0.
#[test]
fn wg_input_filter_bleach_rewrites_inner_before_aead_and_outer_19326() {
    for outer_v6 in [false, true] {
        let (forwarding, peer_engine) = wg_forwarding_with_outer(outer_v6, 1500, |snap| {
            if let Some(lan) = snap.interfaces.iter_mut().find(|i| i.ifindex == INGRESS_IFINDEX) {
                lan.filter_input_v4 = "bleach-v4".to_string();
                lan.filter_input_v6 = "bleach-v6".to_string();
            }
            snap.filters.push(FirewallFilterSnapshot {
                name: "bleach-v4".to_string(),
                family: "inet".to_string(),
                terms: vec![FirewallTermSnapshot {
                    name: "bleach-ef".to_string(),
                    dscp_values: vec![EF_DSCP],
                    action: "accept".to_string(),
                    dscp_rewrite: Some(BE_DSCP),
                    ..Default::default()
                }],
                ..Default::default()
            });
            snap.filters.push(FirewallFilterSnapshot {
                name: "bleach-v6".to_string(),
                family: "inet6".to_string(),
                terms: vec![FirewallTermSnapshot {
                    name: "bleach-ef".to_string(),
                    dscp_values: vec![EF_DSCP],
                    action: "accept".to_string(),
                    dscp_rewrite: Some(BE_DSCP),
                    ..Default::default()
                }],
                ..Default::default()
            });
        });
        let decision = wg_decision();

        // IPv4 inner (EF=46, ECN=ECT(0))
        let v4_frame =
            build_ipv4_udp_frame_with_tos([10, 0, 61, 10], [10, 123, 0, 2], EF_DSCP, ECN_ECT0, 32);
        let req_v4 = build_request_via_filter(&forwarding, &v4_frame, &decision);
        assert_eq!(req_v4.dscp_rewrite, Some(BE_DSCP));
        let tx_v4 = dispatch_single_request(&forwarding, &v4_frame, req_v4);
        assert_eq!(tx_v4.len(), 1);
        let (outer_ip, inner_ip) = split_and_decrypt_wg_frame(&tx_v4[0].bytes, &peer_engine);
        let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(&inner_ip);
        assert_eq!(
            inner_dscp, BE_DSCP,
            "WG (outer_v6={outer_v6}) decrypted inner IPv4 DSCP must be bleached to BE"
        );
        assert_eq!(inner_ecn, ECN_ECT0, "WG decrypted inner IPv4 ECN must be preserved");
        assert_eq!(inner_csum, 0, "WG decrypted inner IPv4 header checksum must verify");
        if outer_v6 {
            let (outer_dscp, outer_ecn, _) = ipv6_dscp_ecn_flow_label(&outer_ip);
            assert_eq!(outer_dscp, BE_DSCP, "WG outer IPv6 DSCP must match inner BE");
            assert_eq!(outer_ecn, ECN_ECT0, "WG outer IPv6 ECN must copy inner");
        } else {
            let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(&outer_ip);
            assert_eq!(outer_dscp, BE_DSCP, "WG outer IPv4 DSCP must match inner BE");
            assert_eq!(outer_ecn, ECN_ECT0, "WG outer IPv4 ECN must copy inner");
            assert_eq!(outer_csum, 0, "WG outer IPv4 checksum must verify");
        }

        // IPv6 inner (EF=46, ECN=ECT(1), flow label=0x5a3c1)
        let v6_src = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let v6_dst = [0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        let v6_frame =
            build_ipv6_udp_frame_with_tc(v6_src, v6_dst, EF_DSCP, ECN_ECT1, V6_FLOW_LABEL, 32);
        let req_v6 = build_request_via_filter(&forwarding, &v6_frame, &decision);
        assert_eq!(req_v6.dscp_rewrite, Some(BE_DSCP));
        let tx_v6 = dispatch_single_request(&forwarding, &v6_frame, req_v6);
        assert_eq!(tx_v6.len(), 1);
        let (outer_ip, inner_ip) = split_and_decrypt_wg_frame(&tx_v6[0].bytes, &peer_engine);
        let (inner_dscp, inner_ecn, inner_fl) = ipv6_dscp_ecn_flow_label(&inner_ip);
        assert_eq!(
            inner_dscp, BE_DSCP,
            "WG (outer_v6={outer_v6}) decrypted inner IPv6 DSCP must be bleached to BE"
        );
        assert_eq!(inner_ecn, ECN_ECT1, "WG decrypted inner IPv6 ECN must be preserved");
        assert_eq!(inner_fl, V6_FLOW_LABEL, "WG decrypted inner IPv6 flow label must be preserved");
        if outer_v6 {
            let (outer_dscp, outer_ecn, _) = ipv6_dscp_ecn_flow_label(&outer_ip);
            assert_eq!(outer_dscp, BE_DSCP, "WG outer IPv6 DSCP must match inner BE");
            assert_eq!(outer_ecn, ECN_ECT1, "WG outer IPv6 ECN must copy inner");
        } else {
            let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(&outer_ip);
            assert_eq!(outer_dscp, BE_DSCP, "WG outer IPv4 DSCP must match inner BE");
            assert_eq!(outer_ecn, ECN_ECT1, "WG outer IPv4 ECN must copy inner");
            assert_eq!(outer_csum, 0, "WG outer IPv4 checksum must verify");
        }
    }
}

/// TCP segmentation over GRE and WireGuard (`segment_forwarded_tcp_frames_from_frame_with_dscp`)
/// must apply `dscp_rewrite` to every inner segment before encap so both inner
/// and outer headers of every segment carry the remarked DSCP.
#[test]
fn tcp_segmentation_over_gre_and_wg_rewrites_inner_and_outer_dscp_19326() {
    // 1) GRE: outer MTU 1500 -> inner budget 1476; send a 1600-byte TCP payload -> 2 segments.
    let gre_snap = gre_snapshot_with_outer(true, 1500);
    let gre_fwd = build_forwarding_state(&gre_snap);
    let gre_dec = gre_decision(true);
    let tcp_frame =
        build_ipv4_tcp_frame_with_tos([10, 0, 61, 10], [10, 255, 192, 41], EF_DSCP, ECN_ECT0, 1600);
    let gre_meta = meta_for_frame(&tcp_frame, INGRESS_IFINDEX as u32);
    let gre_segs = segment_forwarded_tcp_frames_from_frame_with_dscp(
        &tcp_frame,
        gre_meta,
        &gre_dec,
        &gre_fwd,
        false,
        None,
        None,
        Some(BE_DSCP),
    )
    .expect("GRE TCP segmentation must produce segments");
    assert!(gre_segs.len() >= 2, "expected multiple GRE TCP segments, got {}", gre_segs.len());
    for (idx, (seg_bytes, _)) in gre_segs.iter().enumerate() {
        let (outer_ip, inner_ip) = split_gre_frame(seg_bytes);
        let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(inner_ip);
        let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(outer_ip);
        assert_eq!(inner_dscp, BE_DSCP, "GRE segment {idx} inner DSCP must be bleached");
        assert_eq!(inner_ecn, ECN_ECT0, "GRE segment {idx} inner ECN preserved");
        assert_eq!(inner_csum, 0, "GRE segment {idx} inner checksum valid");
        assert_eq!(outer_dscp, BE_DSCP, "GRE segment {idx} outer DSCP must match inner");
        assert_eq!(outer_ecn, ECN_ECT0);
        assert_eq!(outer_csum, 0);
    }

    // 2) WireGuard: outer MTU 1500 -> WG inner budget 1440; send 1600-byte TCP -> 2 segments.
    let (wg_fwd, peer_engine) = wg_forwarding_with_outer(false, 1500, |_| {});
    let wg_dec = wg_decision();
    let wg_tcp =
        build_ipv4_tcp_frame_with_tos([10, 0, 61, 10], [10, 123, 0, 2], EF_DSCP, ECN_ECT0, 1600);
    let wg_meta = meta_for_frame(&wg_tcp, INGRESS_IFINDEX as u32);
    let wg_segs = segment_forwarded_tcp_frames_from_frame_with_dscp(
        &wg_tcp,
        wg_meta,
        &wg_dec,
        &wg_fwd,
        false,
        None,
        None,
        Some(AF31_DSCP),
    )
    .expect("WG TCP segmentation must produce segments");
    assert!(wg_segs.len() >= 2, "expected multiple WG TCP segments, got {}", wg_segs.len());
    for (idx, (seg_bytes, _)) in wg_segs.iter().enumerate() {
        let (outer_ip, inner_ip) = split_and_decrypt_wg_frame(seg_bytes, &peer_engine);
        let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(&inner_ip);
        let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(&outer_ip);
        assert_eq!(inner_dscp, AF31_DSCP, "WG segment {idx} decrypted inner DSCP must be AF31");
        assert_eq!(inner_ecn, ECN_ECT0);
        assert_eq!(inner_csum, 0);
        assert_eq!(outer_dscp, AF31_DSCP, "WG segment {idx} outer DSCP must match inner");
        assert_eq!(outer_ecn, ECN_ECT0);
        assert_eq!(outer_csum, 0);
    }
}

/// NAT64 (IPv6 -> IPv4) egressing GRE and WireGuard must apply `dscp_rewrite`
/// to the translated inner IPv4 header before encapsulation so both inner and
/// outer carry the remarked DSCP.
#[test]
fn nat64_over_gre_and_wg_rewrites_translated_inner_and_outer_dscp_19326() {
    let v6_src = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    // 64:ff9b::10.123.0.2
    let v6_dst = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 10, 123, 0, 2];
    let v6_frame =
        build_ipv6_udp_frame_with_tc(v6_src, v6_dst, EF_DSCP, ECN_ECT0, V6_FLOW_LABEL, 32);

    // 1) NAT64 -> GRE
    let gre_fwd = build_forwarding_state(&gre_snapshot_with_outer(true, 1500));
    let mut gre_dec = gre_decision(true);
    gre_dec.nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 192, 42))),
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 123, 0, 2))),
        rewrite_src_port: Some(41234),
        rewrite_dst_port: None,
        nat64: true,
        nptv6: false,
        source_nat_icmp: None,
    };
    let mut gre_req = test_live_forward_request_for_frame(v6_frame.len(), gre_dec);
    gre_req.meta = meta_for_frame(&v6_frame, INGRESS_IFINDEX as u32).into();
    gre_req.dscp_rewrite = Some(BE_DSCP);
    let gre_tx = dispatch_single_request(&gre_fwd, &v6_frame, gre_req);
    assert_eq!(gre_tx.len(), 1);
    let (outer_ip, inner_ip) = split_gre_frame(&gre_tx[0].bytes);
    let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(inner_ip);
    let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(outer_ip);
    assert_eq!(inner_dscp, BE_DSCP, "NAT64->GRE translated inner IPv4 DSCP must be BE");
    assert_eq!(inner_ecn, ECN_ECT0);
    assert_eq!(inner_csum, 0);
    assert_eq!(outer_dscp, BE_DSCP, "NAT64->GRE outer IPv4 DSCP must match inner BE");
    assert_eq!(outer_ecn, ECN_ECT0);
    assert_eq!(outer_csum, 0);

    // 2) NAT64 -> WireGuard
    let (wg_fwd, peer_engine) = wg_forwarding_with_outer(false, 1500, |_| {});
    let mut wg_dec = wg_decision();
    wg_dec.nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(10, 123, 0, 1))),
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 123, 0, 2))),
        rewrite_src_port: Some(41235),
        rewrite_dst_port: None,
        nat64: true,
        nptv6: false,
        source_nat_icmp: None,
    };
    let mut wg_req = test_live_forward_request_for_frame(v6_frame.len(), wg_dec);
    wg_req.meta = meta_for_frame(&v6_frame, INGRESS_IFINDEX as u32).into();
    wg_req.dscp_rewrite = Some(BE_DSCP);
    let wg_tx = dispatch_single_request(&wg_fwd, &v6_frame, wg_req);
    assert_eq!(wg_tx.len(), 1);
    let (outer_ip, inner_ip) = split_and_decrypt_wg_frame(&wg_tx[0].bytes, &peer_engine);
    let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(&inner_ip);
    let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(&outer_ip);
    assert_eq!(inner_dscp, BE_DSCP, "NAT64->WG decrypted inner IPv4 DSCP must be BE");
    assert_eq!(inner_ecn, ECN_ECT0);
    assert_eq!(inner_csum, 0);
    assert_eq!(outer_dscp, BE_DSCP, "NAT64->WG outer IPv4 DSCP must match inner BE");
    assert_eq!(outer_ecn, ECN_ECT0);
    assert_eq!(outer_csum, 0);
}

/// Sub-1280 IPv6-inner outer-IPv4 fragmentation over GRE and WireGuard must
/// rewrite the inner IPv6 DSCP before encap/fragmentation so every outer IPv4
/// fragment AND the reassembled inner IPv6 packet carry the remarked DSCP.
#[test]
fn sub1280_outer_frag_over_gre_and_wg_rewrites_inner_and_outer_dscp_19326() {
    let v6_src = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_dst = [0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
    // 1280-byte IPv6 datagram (40 IPv6 + 8 UDP + 1232 payload = 1280).
    let v6_frame =
        build_ipv6_udp_frame_with_tc(v6_src, v6_dst, EF_DSCP, ECN_ECT1, V6_FLOW_LABEL, 1232);

    // 1) GRE with outer MTU 1280 (inner budget 1256 < 1280 -> outer IPv4 fragmentation).
    let gre_fwd = build_forwarding_state(&gre_snapshot_with_outer(true, 1280));
    let mut gre_req = test_live_forward_request_for_frame(v6_frame.len(), gre_decision(true));
    gre_req.meta = meta_for_frame(&v6_frame, INGRESS_IFINDEX as u32).into();
    gre_req.dscp_rewrite = Some(BE_DSCP);
    let gre_frags = dispatch_single_request(&gre_fwd, &v6_frame, gre_req);
    assert!(gre_frags.len() >= 2, "expected outer IPv4 fragments for sub-1280 GRE");
    let mut gre_payload = Vec::new();
    for (idx, frag) in gre_frags.iter().enumerate() {
        let outer_l3 = frame_l3_offset(&frag.bytes).expect("outer l3");
        let outer_ip = &frag.bytes[outer_l3..];
        let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(outer_ip);
        assert_eq!(outer_dscp, BE_DSCP, "GRE outer frag {idx} DSCP must be BE");
        assert_eq!(outer_ecn, ECN_ECT1, "GRE outer frag {idx} ECN preserved");
        assert_eq!(outer_csum, 0, "GRE outer frag {idx} checksum valid");
        let total_len = u16::from_be_bytes([outer_ip[2], outer_ip[3]]) as usize;
        gre_payload.extend_from_slice(&outer_ip[20..total_len]);
    }
    let inner_v6 = &gre_payload[4..]; // 4-byte GRE header
    let (inner_dscp, inner_ecn, inner_fl) = ipv6_dscp_ecn_flow_label(inner_v6);
    assert_eq!(inner_dscp, BE_DSCP, "reassembled sub-1280 GRE inner IPv6 DSCP must be BE");
    assert_eq!(inner_ecn, ECN_ECT1);
    assert_eq!(inner_fl, V6_FLOW_LABEL);

    // 2) WireGuard with outer MTU 1300 (WG inner budget 1232 < 1280 -> outer IPv4 fragmentation).
    let (wg_fwd, peer_engine) = wg_forwarding_with_outer(false, 1300, |_| {});
    let mut wg_req = test_live_forward_request_for_frame(v6_frame.len(), wg_decision());
    wg_req.meta = meta_for_frame(&v6_frame, INGRESS_IFINDEX as u32).into();
    wg_req.dscp_rewrite = Some(BE_DSCP);
    let wg_frags = dispatch_single_request(&wg_fwd, &v6_frame, wg_req);
    assert!(wg_frags.len() >= 2, "expected outer IPv4 fragments for sub-1280 WG");
    let mut udp_reassembled = Vec::new();
    for (idx, frag) in wg_frags.iter().enumerate() {
        let outer_l3 = frame_l3_offset(&frag.bytes).expect("outer l3");
        let outer_ip = &frag.bytes[outer_l3..];
        let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(outer_ip);
        assert_eq!(outer_dscp, BE_DSCP, "WG outer frag {idx} DSCP must be BE");
        assert_eq!(outer_ecn, ECN_ECT1, "WG outer frag {idx} ECN preserved");
        assert_eq!(outer_csum, 0, "WG outer frag {idx} checksum valid");
        let total_len = u16::from_be_bytes([outer_ip[2], outer_ip[3]]) as usize;
        udp_reassembled.extend_from_slice(&outer_ip[20..total_len]);
    }
    let wg_record = &udp_reassembled[8..]; // 8-byte UDP header
    let mut decrypted = vec![0u8; wg_record.len()];
    let outcome = peer_engine
        .try_decap(wg_record, &mut decrypted)
        .expect("peer WG decrypt of reassembled outer fragments must succeed");
    decrypted.truncate(outcome.len);
    let (inner_dscp, inner_ecn, inner_fl) = ipv6_dscp_ecn_flow_label(&decrypted);
    assert_eq!(inner_dscp, BE_DSCP, "reassembled sub-1280 WG decrypted inner IPv6 DSCP must be BE");
    assert_eq!(inner_ecn, ECN_ECT1);
    assert_eq!(inner_fl, V6_FLOW_LABEL);
}

/// Local-origin GRE (`build_local_origin_tunnel_tx_request`) must evaluate
/// CoS/output-filter DSCP rewrite BEFORE GRE encapsulation so both inner and
/// outer headers carry the remarked DSCP (and `from dscp` matches the packet's
/// actual DSCP).
#[test]
fn local_origin_gre_output_filter_rewrites_inner_and_outer_dscp_19326() {
    let mut snap = gre_snapshot_with_outer(true, 1500);
    if let Some(gre_iface) = snap.interfaces.iter_mut().find(|i| i.ifindex == GRE_IFINDEX) {
        gre_iface.filter_output_v4 = "out-bleach".to_string();
    }
    snap.filters.push(FirewallFilterSnapshot {
        name: "out-bleach".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "bleach-ef".to_string(),
            dscp_values: vec![EF_DSCP],
            action: "accept".to_string(),
            dscp_rewrite: Some(BE_DSCP),
            ..Default::default()
        }],
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snap);
    let mut ha_runtime = BTreeMap::new();
    ha_runtime.insert(
        1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: u64::MAX,
            lease: crate::afxdp::types::HAForwardingLease::ActiveUntil(u64::MAX),
        },
    );
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let ike_exchanges = crate::afxdp::forwarding::IkeExchangeTable::new();
    let v4_frame =
        build_ipv4_udp_frame_with_tos([10, 255, 192, 42], [10, 255, 192, 41], EF_DSCP, ECN_ECT0, 24);
    let raw_ip = &v4_frame[14..];
    let plan = build_local_origin_tunnel_tx_request(
        raw_ip,
        1,
        &forwarding,
        &ha_runtime,
        &dynamic_neighbors,
        &ike_exchanges,
    )
    .expect("local-origin GRE plan must build");
    let (outer_ip, inner_ip) = split_gre_frame(&plan.tx_request.bytes);
    let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(inner_ip);
    let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(outer_ip);
    assert_eq!(inner_dscp, BE_DSCP, "local-origin GRE inner DSCP must be bleached to BE");
    assert_eq!(inner_ecn, ECN_ECT0);
    assert_eq!(inner_csum, 0);
    assert_eq!(outer_dscp, BE_DSCP, "local-origin GRE outer DSCP must match inner BE");
    assert_eq!(outer_ecn, ECN_ECT0);
    assert_eq!(outer_csum, 0);
}

/// Non-tunnel regression parity: a plain Ethernet forward with `dscp_rewrite`
/// still carries `dscp_rewrite` onto TX/drain and rewrites the packet's DSCP
/// cleanly with preserved ECN and valid IPv4 header checksum.
#[test]
fn non_tunnel_egress_dscp_rewrite_parity_19326() {
    let forwarding = test_forwarding_with_egress_mtu(1500);
    let decision = test_forwarding_decision_to_bound_ifindex(UNDERLAY_BIND_IFINDEX);
    let v4_frame =
        build_ipv4_udp_frame_with_tos([10, 0, 61, 10], [203, 0, 113, 9], EF_DSCP, ECN_ECT0, 24);
    let mut req = test_live_forward_request_for_frame(v4_frame.len(), decision);
    req.meta = meta_for_frame(&v4_frame, INGRESS_IFINDEX as u32).into();
    req.dscp_rewrite = Some(BE_DSCP);

    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, INGRESS_IFINDEX, 0),
        BindingWorker::new_for_mirror_test(1, 0, UNDERLAY_BIND_IFINDEX, 0),
    ];
    unsafe {
        bindings[0]
            .umem
            .area()
            .slice_mut_unchecked(0, v4_frame.len())
    }
    .expect("ingress UMEM")
    .copy_from_slice(&v4_frame);
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut pending = vec![req];
    let mut post_recycles = Vec::new();
    let ingress_ident = bindings[0].identity();
    let ingress_live = &*bindings[0].live as *const BindingLiveState;
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = BTreeMap::new();
    let mut dbg = DebugPollCounters::default();
    let (left, rest) = bindings.split_at_mut(0);
    let (ingress, right) = rest.split_first_mut().expect("ingress");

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
        &forwarding,
        None,
        &ingress_ident,
        unsafe { &*ingress_live },
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        &mut BatchCounters::default(),
        0,
        &worker_commands_by_id,
    );

    // Non-tunnel direct TX enqueues a PreparedTxRequest with dscp_rewrite preserved,
    // which TX/drain applies to the UMEM frame.
    let prepared = bindings[1]
        .tx_pipeline
        .pending_tx_prepared
        .pop_front()
        .expect("non-tunnel prepared tx request");
    assert_eq!(prepared.dscp_rewrite, Some(BE_DSCP));
    let mut frame_copy = bindings[1]
        .umem
        .area()
        .slice(prepared.offset as usize, prepared.len as usize)
        .expect("prepared slice")
        .to_vec();
    crate::afxdp::frame::apply_dscp_rewrite_to_frame(
        &mut frame_copy,
        prepared.dscp_rewrite.unwrap(),
    )
    .expect("dscp rewrite must succeed");
    let l3 = frame_l3_offset(&frame_copy).expect("l3");
    let (dscp, ecn, csum) = ipv4_dscp_ecn_csum(&frame_copy[l3..]);
    assert_eq!(dscp, BE_DSCP);
    assert_eq!(ecn, ECN_ECT0);
    assert_eq!(csum, 0);
}

/// Flowless transit (IPv4 non-first fragment) with an egress output filter
/// `then dscp be` (#19309 + #19326) over GRE and WireGuard must bleach both
/// inner and outer DSCP headers.
#[test]
fn flowless_non_first_frag_over_gre_and_wg_rewrites_inner_and_outer_dscp_19326() {
    let build_non_first_frag = |src: [u8; 4], dst: [u8; 4]| -> Vec<u8> {
        let mut frame = build_ipv4_udp_frame_with_tos(src, dst, EF_DSCP, ECN_ECT0, 24);
        // Set fragment offset = 1 (8 bytes) so this is a non-first fragment.
        frame[14 + 6..14 + 8].copy_from_slice(&0x0001u16.to_be_bytes());
        frame[14 + 10..14 + 12].fill(0);
        let csum = checksum16(&frame[14..34]);
        frame[14 + 10..14 + 12].copy_from_slice(&csum.to_be_bytes());
        frame
    };

    // 1) GRE with output filter on gr-0/0/0.0
    let mut gre_snap = gre_snapshot_with_outer(true, 1500);
    if let Some(gre_iface) = gre_snap.interfaces.iter_mut().find(|i| i.ifindex == GRE_IFINDEX) {
        gre_iface.filter_output_v4 = "out-bleach".to_string();
    }
    gre_snap.filters.push(FirewallFilterSnapshot {
        name: "out-bleach".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "bleach-ef".to_string(),
            dscp_values: vec![EF_DSCP],
            action: "accept".to_string(),
            dscp_rewrite: Some(BE_DSCP),
            ..Default::default()
        }],
        ..Default::default()
    });
    let gre_fwd = build_forwarding_state(&gre_snap);
    let gre_frag = build_non_first_frag([10, 0, 61, 10], [10, 255, 192, 41]);
    let bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, INGRESS_IFINDEX, 0),
        BindingWorker::new_for_mirror_test(1, 0, UNDERLAY_BIND_IFINDEX, 0),
    ];
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let ident = bindings[0].identity();
    let gre_meta = meta_for_frame(&gre_frag, INGRESS_IFINDEX as u32);
    let gre_dec = gre_decision(true);
    let gre_req = build_live_forward_request_from_frame_with_dynamic(
        &lookup,
        0,
        &ident,
        XdpDesc {
            addr: 0,
            len: gre_frag.len() as u32,
            options: 0,
        },
        &gre_frag,
        gre_meta,
        &gre_dec,
        &gre_fwd,
        None,
        Some(TEST_WAN_ZONE_ID),
        false,
        1_000_000,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("flowless GRE forward request must be admitted");
    assert_eq!(gre_req.dscp_rewrite, Some(BE_DSCP));
    let gre_tx = dispatch_single_request(&gre_fwd, &gre_frag, gre_req);
    assert_eq!(gre_tx.len(), 1);
    let (outer_ip, inner_ip) = split_gre_frame(&gre_tx[0].bytes);
    let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(inner_ip);
    let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(outer_ip);
    assert_eq!(inner_dscp, BE_DSCP, "flowless GRE inner IPv4 DSCP must be BE");
    assert_eq!(inner_ecn, ECN_ECT0);
    assert_eq!(inner_csum, 0);
    assert_eq!(outer_dscp, BE_DSCP, "flowless GRE outer IPv4 DSCP must match inner BE");
    assert_eq!(outer_ecn, ECN_ECT0);
    assert_eq!(outer_csum, 0);

    // 2) WireGuard with output filter on wg0.0
    let (wg_fwd, peer_engine) = wg_forwarding_with_outer(false, 1500, |snap| {
        if let Some(wg_iface) = snap.interfaces.iter_mut().find(|i| i.ifindex == WG_IFINDEX) {
            wg_iface.filter_output_v4 = "out-bleach".to_string();
        }
        snap.filters.push(FirewallFilterSnapshot {
            name: "out-bleach".to_string(),
            family: "inet".to_string(),
            terms: vec![FirewallTermSnapshot {
                name: "bleach-ef".to_string(),
                dscp_values: vec![EF_DSCP],
                action: "accept".to_string(),
                dscp_rewrite: Some(BE_DSCP),
                ..Default::default()
            }],
            ..Default::default()
        });
    });
    let wg_frag = build_non_first_frag([10, 0, 61, 10], [10, 123, 0, 2]);
    let wg_meta = meta_for_frame(&wg_frag, INGRESS_IFINDEX as u32);
    let wg_dec = wg_decision();
    let wg_req = build_live_forward_request_from_frame_with_dynamic(
        &lookup,
        0,
        &ident,
        XdpDesc {
            addr: 0,
            len: wg_frag.len() as u32,
            options: 0,
        },
        &wg_frag,
        wg_meta,
        &wg_dec,
        &wg_fwd,
        None,
        Some(TEST_WAN_ZONE_ID),
        false,
        1_000_000,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("flowless WG forward request must be admitted");
    assert_eq!(wg_req.dscp_rewrite, Some(BE_DSCP));
    let wg_tx = dispatch_single_request(&wg_fwd, &wg_frag, wg_req);
    assert_eq!(wg_tx.len(), 1);
    let (outer_ip, inner_ip) = split_and_decrypt_wg_frame(&wg_tx[0].bytes, &peer_engine);
    let (inner_dscp, inner_ecn, inner_csum) = ipv4_dscp_ecn_csum(&inner_ip);
    let (outer_dscp, outer_ecn, outer_csum) = ipv4_dscp_ecn_csum(&outer_ip);
    assert_eq!(inner_dscp, BE_DSCP, "flowless WG decrypted inner IPv4 DSCP must be BE");
    assert_eq!(inner_ecn, ECN_ECT0);
    assert_eq!(inner_csum, 0);
    assert_eq!(outer_dscp, BE_DSCP, "flowless WG outer IPv4 DSCP must match inner BE");
    assert_eq!(outer_ecn, ECN_ECT0);
    assert_eq!(outer_csum, 0);
}
