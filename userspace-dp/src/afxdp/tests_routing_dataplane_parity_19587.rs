//! Comprehensive unit & dataplane tests for issue #19587:
//!   1. Static WCMP weights (3:1 split across 2,000 flows within +/- 3%, flow pinning, failover)
//!   2. Generalized per-instance `next-table` (>100 VRF pairs + max 4-hop recursion bound)
//!   3. Static ARP/ND permanent neighbors (immediate forward, immune to GC sweeps)
//!   4. RFC 2890 GRE sequence numbers (monotonic encap + strict decap ordering/missing drop)
//!   5. IEEE 802.1ad QinQ (0x88a8 S-TAG + 0x8100 C-TAG RX/TX parse, strip, push, rewrite)
//!   6. Paired virtual loopback (`lt-*`) inter-VRF/inter-zone forwarding + TTL/hop guards

use super::*;
use crate::{
    ConfigSnapshot, InterfaceAddressSnapshot, InterfaceSnapshot, NeighborSnapshot, RouteSnapshot,
    TunnelEndpointSnapshot, ZoneSnapshot,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

fn make_ipv4_tcp_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    outer_tag: Option<(u16, u16)>,
    inner_vlan: Option<u16>,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    ttl: u8,
) -> (Vec<u8>, usize) {
    let mut frame = Vec::new();
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    if let Some((tpid, vid)) = outer_tag {
        frame.extend_from_slice(&tpid.to_be_bytes());
        frame.extend_from_slice(&(vid & 0x0fff).to_be_bytes());
        if let Some(ivid) = inner_vlan {
            frame.extend_from_slice(&0x8100u16.to_be_bytes());
            frame.extend_from_slice(&(ivid & 0x0fff).to_be_bytes());
        }
    }
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l3 = frame.len();
    let total_len: u16 = 40;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    ip[8] = ttl;
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let csum = crate::afxdp::frame::checksum::checksum16(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&ip);

    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x02; // SYN
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    let tcp_csum = crate::afxdp::frame::checksum::checksum16_ipv4(src_ip, dst_ip, PROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
    frame.extend_from_slice(&tcp);
    (frame, l3)
}

#[test]
fn static_wcmp_3_to_1_split_and_flow_pinning_19587() {
    let snapshot = ConfigSnapshot {
        zones: vec![ZoneSnapshot {
            name: "wan".to_string(),
            id: 2,
            ..Default::default()
        }],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "wan".to_string(),
                egress_zone: "wan".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/2".to_string(),
                zone: "wan".to_string(),
                egress_zone: "wan".to_string(),
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 12,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:12".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.3.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        routes: vec![RouteSnapshot {
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "10.50.0.0/16".to_string(),
            next_hops: vec![
                "192.0.2.2@ge-0/0/1".to_string(),
                "192.0.3.2@ge-0/0/2".to_string(),
            ],
            next_hop_weights: vec![3, 1],
            preference: 5,
            ..Default::default()
        }],
        neighbors: vec![
            NeighborSnapshot {
                interface: "ge-0-0-1".to_string(),
                ifindex: 11,
                family: "inet".to_string(),
                ip: "192.0.2.2".to_string(),
                mac: "00:11:22:33:44:11".to_string(),
                state: "reachable".to_string(),
                ..Default::default()
            },
            NeighborSnapshot {
                interface: "ge-0-0-2".to_string(),
                ifindex: 12,
                family: "inet".to_string(),
                ip: "192.0.3.2".to_string(),
                mac: "00:11:22:33:44:22".to_string(),
                state: "reachable".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let state = build_forwarding_state(&snapshot);
    let dyn_neigh = Arc::new(ShardedNeighborMap::new());
    let mut heavy = 0usize;
    let mut light = 0usize;
    const FLOWS: u16 = 2000;
    for p in 1000..(1000 + FLOWS) {
        let key = crate::session::SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, (p >> 8) as u8, (p & 0xff) as u8)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 50, 1, 10)),
            src_port: p,
            dst_port: 443,
            discriminator: crate::session::TunnelDiscriminator::None,
            routing_domain: 0,
        };
        let hash = ecmp_hash_flow(&key);
        let r1 = lookup_forwarding_resolution_inner_ecmp(
            &state,
            Some(&dyn_neigh),
            key.dst_ip,
            Some("inet.0"),
            Some(hash),
        )
        .resolution;
        let r2 = lookup_forwarding_resolution_inner_ecmp(
            &state,
            Some(&dyn_neigh),
            key.dst_ip,
            Some("inet.0"),
            Some(hash),
        )
        .resolution;
        assert_eq!(r1.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(
            r1.egress_ifindex, r2.egress_ifindex,
            "same 5-tuple flow must stay pinned without reordering"
        );
        match r1.egress_ifindex {
            11 => heavy += 1,
            12 => light += 1,
            other => panic!("unexpected egress {other}"),
        }
    }
    let heavy_pct = (heavy as f64) * 100.0 / f64::from(FLOWS);
    assert!(
        (72.0..=78.0).contains(&heavy_pct),
        "3:1 WCMP split must fall within 75% +/- 3%, got {heavy_pct:.2}% ({heavy}/{FLOWS}, light={light})"
    );
}

#[test]
fn per_instance_next_table_4_hop_limit_and_over_100_vrfs_19587() {
    // 1. Chain of 4 hops (vrf0 -> vrf1 -> vrf2 -> vrf3 -> vrf4 -> egress) succeeds;
    //    5th hop (vrf_pre -> vrf0 -> ... -> vrf4) exceeds MAX_NEXT_TABLE_DEPTH=4 and fails closed.
    let mut snapshot = ConfigSnapshot {
        zones: vec![ZoneSnapshot {
            name: "wan".to_string(),
            id: 2,
            ..Default::default()
        }],
        interfaces: vec![InterfaceSnapshot {
            name: "ge-0/0/1".to_string(),
            zone: "wan".to_string(),
            egress_zone: "wan".to_string(),
            routing_instance: "vrf4".to_string(),
            linux_name: "ge-0-0-1".to_string(),
            ifindex: 21,
            mtu: 1500,
            hardware_addr: "02:00:00:00:00:21".to_string(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "192.0.2.1/24".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        neighbors: vec![NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex: 21,
            family: "inet".to_string(),
            ip: "192.0.2.2".to_string(),
            mac: "00:11:22:33:44:21".to_string(),
            state: "permanent".to_string(),
            ..Default::default()
        }],
        routes: vec![
            RouteSnapshot {
                table: "vrf_pre.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.88.0.0/24".to_string(),
                next_table: "vrf0".to_string(),
                next_table_route: true,
                preference: 5,
                ..Default::default()
            },
            RouteSnapshot {
                table: "vrf0.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.88.0.0/24".to_string(),
                next_table: "vrf1".to_string(),
                next_table_route: true,
                preference: 5,
                ..Default::default()
            },
            RouteSnapshot {
                table: "vrf1.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.88.0.0/24".to_string(),
                next_table: "vrf2".to_string(),
                next_table_route: true,
                preference: 5,
                ..Default::default()
            },
            RouteSnapshot {
                table: "vrf2.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.88.0.0/24".to_string(),
                next_table: "vrf3".to_string(),
                next_table_route: true,
                preference: 5,
                ..Default::default()
            },
            RouteSnapshot {
                table: "vrf3.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.88.0.0/24".to_string(),
                next_table: "vrf4".to_string(),
                next_table_route: true,
                preference: 5,
                ..Default::default()
            },
            RouteSnapshot {
                table: "vrf4.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.88.0.0/24".to_string(),
                next_hops: vec!["192.0.2.2@ge-0/0/1".to_string()],
                preference: 5,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    // Add 110 extra VRF leak pairs (220 routes) to verify > 100 VRF pairs work in Rust FIB.
    for i in 0..110u8 {
        snapshot.routes.push(RouteSnapshot {
            table: format!("pair-a-{i}.inet.0"),
            family: "inet".to_string(),
            destination: format!("10.200.{i}.0/24"),
            next_table: "vrf4".to_string(),
            next_table_route: true,
            preference: 5,
            ..Default::default()
        });
        snapshot.routes.push(RouteSnapshot {
            table: "vrf4.inet.0".to_string(),
            family: "inet".to_string(),
            destination: format!("10.200.{i}.0/24"),
            next_hops: vec!["192.0.2.2@ge-0/0/1".to_string()],
            preference: 5,
            ..Default::default()
        });
    }

    let state = build_forwarding_state(&snapshot);
    let dst = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 5));

    // Exactly 4 next-table hops (vrf0 -> vrf1 -> vrf2 -> vrf3 -> vrf4) succeeds.
    let res4 = lookup_forwarding_resolution_inner_ecmp(&state, None, dst, Some("vrf0.inet.0"), None).resolution;
    assert_eq!(res4.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(res4.egress_ifindex, 21);

    // 5 next-table hops (vrf_pre -> vrf0 -> vrf1 -> vrf2 -> vrf3 -> vrf4) hits hop limit.
    let res5 = lookup_forwarding_resolution_inner_ecmp(&state, None, dst, Some("vrf_pre.inet.0"), None).resolution;
    assert_eq!(res5.disposition, ForwardingDisposition::NextTableUnsupported);

    // Pair #109 (> 100th pair) resolves cleanly.
    let res109 = lookup_forwarding_resolution_inner_ecmp(
        &state,
        None,
        IpAddr::V4(Ipv4Addr::new(10, 200, 109, 7)),
        Some("pair-a-109.inet.0"),
        None,
    )
    .resolution;
    assert_eq!(res109.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(res109.egress_ifindex, 21);
}

#[test]
fn static_arp_and_nd_permanent_neighbors_survive_gc_sweeps_19587() {
    let v4_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));
    let v6_ip = IpAddr::V6("2001:db8:1::2".parse::<Ipv6Addr>().unwrap());
    let mac_v4 = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mac_v6 = [0x00, 0x11, 0x22, 0x33, 0x44, 0x66];

    let snapshot = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "ge-0/0/0".to_string(),
            linux_name: "ge-0-0-0".to_string(),
            ifindex: 15,
            mtu: 1500,
            hardware_addr: "02:00:00:00:00:15".to_string(),
            addresses: vec![
                InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.0.1.1/24".to_string(),
                    ..Default::default()
                },
                InterfaceAddressSnapshot {
                    family: "inet6".to_string(),
                    address: "2001:db8:1::1/64".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        neighbors: vec![
            NeighborSnapshot {
                interface: "ge-0-0-0".to_string(),
                ifindex: 15,
                family: "inet".to_string(),
                ip: "10.0.1.2".to_string(),
                mac: "00:11:22:33:44:55".to_string(),
                state: "permanent".to_string(),
                ..Default::default()
            },
            NeighborSnapshot {
                interface: "ge-0-0-0".to_string(),
                ifindex: 15,
                family: "inet6".to_string(),
                ip: "2001:db8:1::2".to_string(),
                mac: "00:11:22:33:44:66".to_string(),
                state: "permanent".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let state = build_forwarding_state(&snapshot);
    assert!(state.parity.is_permanent_neighbor(&(15, v4_ip)));
    assert!(state.parity.is_permanent_neighbor(&(15, v6_ip)));

    // Verify dynamic ShardedNeighborMap permanent protection across GC sweeps.
    let dyn_map = Arc::new(ShardedNeighborMap::new());
    dyn_map.insert_permanent((15, v4_ip), NeighborEntry { mac: mac_v4 });
    dyn_map.insert_permanent((15, v6_ip), NeighborEntry { mac: mac_v6 });
    assert_eq!(dyn_map.remove_if_not_peer_synced(&(15, v4_ip)), None);
    assert_eq!(dyn_map.age_expired_gc_evicted_neighbors(u64::MAX), 0);
    assert_eq!(dyn_map.age_expired_peer_synced_neighbors(u64::MAX), 0);
    assert_eq!(dyn_map.get(&(15, v4_ip)), Some(NeighborEntry { mac: mac_v4 }));
    assert_eq!(dyn_map.get(&(15, v6_ip)), Some(NeighborEntry { mac: mac_v6 }));

    // Immediate forwarding resolution without ARP/NS probes.
    let r4 = lookup_forwarding_resolution_inner_ecmp(&state, Some(&dyn_map), v4_ip, Some("inet.0"), None).resolution;
    assert_eq!(r4.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(r4.neighbor_mac, Some(mac_v4));

    let r6 = lookup_forwarding_resolution_inner_ecmp(&state, Some(&dyn_map), v6_ip, Some("inet6.0"), None).resolution;
    assert_eq!(r6.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(r6.neighbor_mac, Some(mac_v6));
}

#[test]
fn gre_rfc2890_sequence_numbers_encap_and_decap_19587() {
    let snapshot = ConfigSnapshot {
        zones: vec![ZoneSnapshot {
            name: "vpn".to_string(),
            id: 3,
            host_inbound_configured: true,
            host_inbound_system_services: vec!["gre".to_string()],
            ..Default::default()
        }],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0".to_string(),
                zone: "vpn".to_string(),
                egress_zone: "vpn".to_string(),
                linux_name: "ge-0-0-0".to_string(),
                ifindex: 10,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "gr-0/0/0.0".to_string(),
                is_unit: Some(true),
                zone: "vpn".to_string(),
                egress_zone: "vpn".to_string(),
                linux_name: "gr-0-0-0".to_string(),
                ifindex: 50,
                mtu: 1400,
                tunnel: true,
                tunnel_mode: "gre".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.255.0.1/30".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        tunnel_endpoints: vec![TunnelEndpointSnapshot {
            id: 1,
            interface: "gr-0/0/0.0".to_string(),
            linux_name: "gr-0-0-0".to_string(),
            ifindex: 50,
            zone: "vpn".to_string(),
            mtu: 1400,
            mode: "gre".to_string(),
            outer_family: "inet".to_string(),
            source: "192.0.2.1".to_string(),
            destination: "192.0.2.2".to_string(),
            key: 0x1234_5678,
            ttl: 64,
            transport_table: "inet.0".to_string(),
            sequence_numbers: true,
            ..Default::default()
        }],
        ..Default::default()
    };

    let state = build_forwarding_state(&snapshot);
    let seq_state = state
        .parity
        .gre_seq_state(1)
        .expect("GRE sequence state must be initialized");

    let (inner_frame, inner_l3) = make_ipv4_tcp_frame(
        [0x02, 0, 0, 0, 0, 0x50],
        [0x02, 0, 0, 0, 0, 0x99],
        None,
        None,
        Ipv4Addr::new(10, 1, 1, 1),
        Ipv4Addr::new(10, 2, 2, 2),
        12345,
        80,
        64,
    );
    let inner_meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: inner_l3 as u16,
        l4_offset: (inner_l3 + 20) as u16,
        pkt_len: inner_frame.len() as u16,
        ..Default::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 50,
            tx_ifindex: 10,
            tunnel_endpoint_id: 1,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            neighbor_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 1500,
            outer_egress_ifindex: 10,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    // Encap 3 frames and verify monotonic RFC 2890 sequence numbers 0, 1, 2.
    let mut encapped_frames = Vec::new();
    for expected_seq in 0u32..3 {
        let out = crate::afxdp::gre::encapsulate_native_gre_frame(
            &inner_frame,
            inner_meta,
            &decision,
            &state,
        )
        .expect("GRE encap with sequence numbers must succeed");
        let gre_start = 14 + 20;
        let flags = u16::from_be_bytes([out[gre_start], out[gre_start + 1]]);
        assert_eq!(
            flags,
            crate::afxdp::gre::GRE_FLAG_KEY | crate::afxdp::gre::GRE_FLAG_SEQUENCE,
            "GRE flags must carry K|S"
        );
        let wire_key = u32::from_be_bytes(out[gre_start + 4..gre_start + 8].try_into().unwrap());
        assert_eq!(wire_key, 0x1234_5678);
        let wire_seq = u32::from_be_bytes(out[gre_start + 8..gre_start + 12].try_into().unwrap());
        assert_eq!(wire_seq, expected_seq);
        encapped_frames.push(out.to_vec());
    }
    assert_eq!(seq_state.tx_seq_peek(), 3);

    // Decap: flip outer src/dst so packets arrive from peer 192.0.2.2 -> local 192.0.2.1.
    let make_rx_gre = |src_frame: &[u8]| -> (Vec<u8>, UserspaceDpMeta) {
        let mut rx = src_frame.to_vec();
        rx[14 + 12..14 + 16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 2).octets());
        rx[14 + 16..14 + 20].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 1).octets());
        rx[14 + 10] = 0;
        rx[14 + 11] = 0;
        let csum = crate::afxdp::frame::checksum::checksum16(&rx[14..34]);
        rx[14 + 10..14 + 12].copy_from_slice(&csum.to_be_bytes());
        let meta = UserspaceDpMeta {
            ingress_ifindex: 10,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_GRE,
            l3_offset: 14,
            l4_offset: 34,
            pkt_len: rx.len() as u16,
            ..Default::default()
        };
        (rx, meta)
    };

    // Accept seq 0, accept seq 2 (gap ok), reject out-of-order seq 1, reject duplicate seq 2.
    let (rx0, m0) = make_rx_gre(&encapped_frames[0]);
    let (rx1, m1) = make_rx_gre(&encapped_frames[1]);
    let (rx2, m2) = make_rx_gre(&encapped_frames[2]);
    assert!(
        crate::afxdp::gre::try_native_gre_decap_from_frame(&rx0, m0, &state).is_some(),
        "seq 0 must decap"
    );
    assert!(
        crate::afxdp::gre::try_native_gre_decap_from_frame(&rx2, m2, &state).is_some(),
        "seq 2 must decap"
    );
    assert!(
        crate::afxdp::gre::try_native_gre_decap_from_frame(&rx1, m1, &state).is_none(),
        "out-of-order seq 1 must be dropped"
    );
    assert!(
        crate::afxdp::gre::try_native_gre_decap_from_frame(&rx2, m2, &state).is_none(),
        "duplicate seq 2 must be dropped"
    );
    assert_eq!(seq_state.rx_out_of_order_drops(), 2);

    // Packet missing GRE_FLAG_SEQUENCE on a sequence-enforcing tunnel must be dropped.
    let mut rx_noseq = rx0.clone();
    let no_seq_flags = crate::afxdp::gre::GRE_FLAG_KEY;
    rx_noseq[34..36].copy_from_slice(&no_seq_flags.to_be_bytes());
    // Remove the 4-byte sequence field and fix IPv4 total length + checksum.
    rx_noseq.drain(42..46);
    let new_ip_len = (rx_noseq.len() - 14) as u16;
    rx_noseq[16..18].copy_from_slice(&new_ip_len.to_be_bytes());
    rx_noseq[24] = 0;
    rx_noseq[25] = 0;
    let csum = crate::afxdp::frame::checksum::checksum16(&rx_noseq[14..34]);
    rx_noseq[24..26].copy_from_slice(&csum.to_be_bytes());
    let mut m_noseq = m0;
    m_noseq.pkt_len = rx_noseq.len() as u16;
    assert!(
        crate::afxdp::gre::try_native_gre_decap_from_frame(&rx_noseq, m_noseq, &state).is_none(),
        "GRE frame missing S bit on sequence-numbers tunnel must be dropped"
    );
    assert_eq!(seq_state.rx_missing_seq_drops(), 1);
}

#[test]
fn qinq_8021ad_parse_ingress_key_and_egress_tag_rewrite_19587() {
    let snapshot = ConfigSnapshot {
        zones: vec![
            ZoneSnapshot {
                name: "cust_a".to_string(),
                id: 1,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "cust_b".to_string(),
                id: 2,
                ..Default::default()
            },
        ],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0".to_string(),
                linux_name: "ge-0-0-0".to_string(),
                ifindex: 10,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.100".to_string(),
                is_unit: Some(true),
                zone: "cust_a".to_string(),
                egress_zone: "cust_a".to_string(),
                linux_name: "ge-0-0-0.100".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 101,
                parent_ifindex: 10,
                vlan_id: 100,
                inner_vlan_id: 200,
                outer_tpid: 0x88a8,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.100.200.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.101".to_string(),
                is_unit: Some(true),
                zone: "cust_b".to_string(),
                egress_zone: "cust_b".to_string(),
                linux_name: "ge-0-0-0.101".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 102,
                parent_ifindex: 10,
                vlan_id: 100,
                inner_vlan_id: 300,
                outer_tpid: 0x88a8,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.100.201.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let state = build_forwarding_state(&snapshot);
    let (qinq_in, l3) = make_ipv4_tcp_frame(
        [0x02, 0, 0, 0, 0, 0x10],
        [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x01],
        Some((0x88a8, 100)),
        Some(200),
        Ipv4Addr::new(10, 100, 200, 50),
        Ipv4Addr::new(10, 100, 201, 60),
        40000,
        80,
        64,
    );
    assert_eq!(l3, 22);
    assert_eq!(crate::afxdp::frame::frame_l3_offset(&qinq_in), Some(22));
    let parsed = crate::afxdp::frame::qinq::parse_ethernet_tags(&qinq_in).unwrap();
    assert_eq!(parsed.outer_tpid, 0x88a8);
    assert_eq!(parsed.outer_vlan_id, 100);
    assert_eq!(parsed.inner_vlan_id, 200);
    assert_eq!(parsed.inner_ethertype, 0x0800);

    // Same outer VLAN 100, different inner VLANs 200 vs 300 resolve cleanly.
    assert_eq!(
        resolve_ingress_logical_ifindex_with_frame(&state, 10, 100, &qinq_in),
        Some(101)
    );
    assert_eq!(state.parity.resolve_qinq_logical(10, 100, 300), Some(102));
    assert_eq!(state.parity.resolve_qinq_logical(10, 100, 999), None);

    // Forward QinQ(100,200) -> QinQ(100,300): verify exact tag rewrite + TTL decrement.
    let meta = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: 22,
        l4_offset: 42,
        pkt_len: qinq_in.len() as u16,
        ..Default::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 102,
            tx_ifindex: 10,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 100, 201, 60))),
            neighbor_mac: Some([0x00, 0xde, 0xad, 0xbe, 0xef, 0x02]),
            src_mac: Some([0x02, 0, 0, 0, 0, 0x10]),
            tx_vlan_id: 100,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut out = vec![0u8; 256];
    let out_len = crate::afxdp::frame::build_forwarded_frame_into_from_frame(
        &mut out, &qinq_in, meta, &decision, &state, false, None,
    )
    .expect("QinQ->QinQ forward build must succeed");
    let out_frame = &out[..out_len];
    let out_tags = crate::afxdp::frame::qinq::parse_ethernet_tags(out_frame).unwrap();
    assert_eq!(out_tags.l3_offset, 22);
    assert_eq!(out_tags.outer_tpid, 0x88a8);
    assert_eq!(out_tags.outer_vlan_id, 100);
    assert_eq!(out_tags.inner_vlan_id, 300);
    assert_eq!(out_frame[22 + 8], 63, "IPv4 TTL must decrement 64 -> 63");
    assert_eq!(
        crate::afxdp::frame::checksum::checksum16(&out_frame[22..42]),
        0,
        "rewritten IPv4 header checksum must validate"
    );

    // Forward QinQ(100,200) -> untagged (egress_ifindex 10): strips both tags (22 -> 14).
    let mut untagged_dec = decision;
    untagged_dec.resolution.egress_ifindex = 10;
    untagged_dec.resolution.tx_vlan_id = 0;
    let strip_len = crate::afxdp::frame::build_forwarded_frame_into_from_frame(
        &mut out, &qinq_in, meta, &untagged_dec, &state, false, None,
    )
    .expect("QinQ->untagged strip build must succeed");
    assert_eq!(strip_len, qinq_in.len() - 8);
    assert_eq!(
        crate::afxdp::frame::qinq::parse_ethernet_tags(&out[..strip_len]).unwrap().l3_offset,
        14
    );
}

#[test]
fn virtual_loopback_lt_pair_inter_vrf_forwarding_and_loop_guards_19587() {
    let snapshot = ConfigSnapshot {
        zones: vec![
            ZoneSnapshot { name: "z_a".to_string(), id: 1, ..Default::default() },
            ZoneSnapshot { name: "z_b".to_string(), id: 2, ..Default::default() },
        ],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "z_a".to_string(),
                egress_zone: "z_a".to_string(),
                routing_instance: "vrf-a".to_string(),
                routing_domain: 1,
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.1.0.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "lt-0/0/0.1".to_string(),
                is_unit: Some(true),
                zone: "z_a".to_string(),
                egress_zone: "z_a".to_string(),
                routing_instance: "vrf-a".to_string(),
                routing_domain: 1,
                linux_name: "lt-0-0-0.1".to_string(),
                ifindex: 1_000_001,
                peer_ifindex: 1_000_002,
                peer_interface: "lt-0/0/0.2".to_string(),
                mtu: 1500,
                hardware_addr: "02:4c:54:00:00:01".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.200.0.1/30".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "lt-0/0/0.2".to_string(),
                is_unit: Some(true),
                zone: "z_b".to_string(),
                egress_zone: "z_b".to_string(),
                routing_instance: "vrf-b".to_string(),
                routing_domain: 2,
                linux_name: "lt-0-0-0.2".to_string(),
                ifindex: 1_000_002,
                peer_ifindex: 1_000_001,
                peer_interface: "lt-0/0/0.1".to_string(),
                mtu: 1500,
                hardware_addr: "02:4c:54:00:00:02".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.200.0.2/30".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/2".to_string(),
                zone: "z_b".to_string(),
                egress_zone: "z_b".to_string(),
                routing_instance: "vrf-b".to_string(),
                routing_domain: 2,
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 12,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:12".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.2.0.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        routes: vec![
            // VRF-A routes 10.2.0.0/24 across lt-0/0/0.1 to peer IP 10.200.0.2.
            RouteSnapshot {
                table: "vrf-a.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.2.0.0/24".to_string(),
                next_hops: vec!["10.200.0.2@lt-0/0/0.1".to_string()],
                preference: 5,
                ..Default::default()
            },
            // Cyclic test prefix 10.99.0.0/24 bounces lt-0/0/0.1 <-> lt-0/0/0.2.
            RouteSnapshot {
                table: "vrf-a.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.99.0.0/24".to_string(),
                next_hops: vec!["10.200.0.2@lt-0/0/0.1".to_string()],
                preference: 5,
                ..Default::default()
            },
            RouteSnapshot {
                table: "vrf-b.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.99.0.0/24".to_string(),
                next_hops: vec!["10.200.0.1@lt-0/0/0.2".to_string()],
                preference: 5,
                ..Default::default()
            },
        ],
        neighbors: vec![NeighborSnapshot {
            interface: "ge-0-0-2".to_string(),
            ifindex: 12,
            family: "inet".to_string(),
            ip: "10.2.0.50".to_string(),
            mac: "00:bb:cc:dd:ee:50".to_string(),
            state: "permanent".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };

    let state = build_forwarding_state(&snapshot);
    let (frame, l3) = make_ipv4_tcp_frame(
        [0x02, 0, 0, 0, 0, 0x11],
        [0x00, 0x11, 0x11, 0x11, 0x11, 0x11],
        None,
        None,
        Ipv4Addr::new(10, 1, 0, 10),
        Ipv4Addr::new(10, 2, 0, 50),
        50000,
        443,
        64,
    );
    let meta = UserspaceDpMeta {
        ingress_ifindex: 11,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: l3 as u16,
        l4_offset: (l3 + 20) as u16,
        pkt_len: frame.len() as u16,
        ..Default::default()
    };

    // 1. Inter-VRF forwarding across lt-0/0/0.1 -> lt-0/0/0.2 -> ge-0/0/2 inside userspace-dp.
    let res = crate::afxdp::loopback_pair::forward_across_loopback_chain(&state, None, &frame, meta);
    assert_eq!(res.drop_reason, None);
    assert_eq!(res.hops, 1);
    assert_eq!(res.visited_ingress_ifindexes, vec![11, 1_000_002]);
    assert_eq!(res.final_resolution.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(res.final_resolution.egress_ifindex, 12);
    assert_eq!(res.frame[14 + 8], 63, "lt-* hop must decrement IPv4 TTL 64 -> 63");

    // 2. TTL=1 packet expires on the lt-* hop (strict TTL guard).
    let (ttl1_frame, _) = make_ipv4_tcp_frame(
        [0x02, 0, 0, 0, 0, 0x11],
        [0x00, 0x11, 0x11, 0x11, 0x11, 0x11],
        None,
        None,
        Ipv4Addr::new(10, 1, 0, 10),
        Ipv4Addr::new(10, 2, 0, 50),
        50000,
        443,
        1,
    );
    let ttl_res =
        crate::afxdp::loopback_pair::forward_across_loopback_chain(&state, None, &ttl1_frame, meta);
    assert_eq!(ttl_res.drop_reason, Some("ttl_expired"));
    assert_eq!(ttl_res.hops, 0);

    // 3. Misconfigured cyclic lt-0/0/0.1 <-> lt-0/0/0.2 loop stops at MAX_LOOPBACK_HOPS = 4.
    let (loop_frame, _) = make_ipv4_tcp_frame(
        [0x02, 0, 0, 0, 0, 0x11],
        [0x00, 0x11, 0x11, 0x11, 0x11, 0x11],
        None,
        None,
        Ipv4Addr::new(10, 1, 0, 10),
        Ipv4Addr::new(10, 99, 0, 99),
        50000,
        443,
        64,
    );
    let loop_res =
        crate::afxdp::loopback_pair::forward_across_loopback_chain(&state, None, &loop_frame, meta);
    assert_eq!(loop_res.drop_reason, Some("hop_limit_exceeded"));
    assert_eq!(loop_res.hops, crate::afxdp::loopback_pair::MAX_LOOPBACK_HOPS);
}

#[test]
fn gre_sequence_state_cache_line_alignment_and_acl_and_terminal_drop_19587() {
    assert!(
        crate::afxdp::types::GreSequenceState::rx_offset_bytes() >= 64,
        "GreSequenceState TX and RX atomics must sit on separate 64-byte cache lines"
    );
    let snapshot = ConfigSnapshot {
        zones: vec![ZoneSnapshot {
            name: "vpn".to_string(),
            id: 3,
            host_inbound_configured: true,
            host_inbound_system_services: vec!["gre".to_string()],
            ..Default::default()
        }],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0".to_string(),
                zone: "vpn".to_string(),
                egress_zone: "vpn".to_string(),
                linux_name: "ge-0-0-0".to_string(),
                ifindex: 10,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "gr-0/0/0.0".to_string(),
                is_unit: Some(true),
                zone: "vpn".to_string(),
                egress_zone: "vpn".to_string(),
                linux_name: "gr-0-0-0".to_string(),
                ifindex: 50,
                mtu: 1400,
                tunnel: true,
                tunnel_mode: "gre".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.255.0.1/30".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        tunnel_endpoints: vec![TunnelEndpointSnapshot {
            id: 1,
            interface: "gr-0/0/0.0".to_string(),
            linux_name: "gr-0-0-0".to_string(),
            ifindex: 50,
            zone: "vpn".to_string(),
            mtu: 1400,
            mode: "gre".to_string(),
            outer_family: "inet".to_string(),
            source: "192.0.2.1".to_string(),
            destination: "192.0.2.2".to_string(),
            key: 0x42,
            ttl: 64,
            transport_table: "inet.0".to_string(),
            sequence_numbers: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let (inner_frame, inner_l3) = make_ipv4_tcp_frame(
        [0x02, 0, 0, 0, 0, 0x50],
        [0x02, 0, 0, 0, 0, 0x99],
        None,
        None,
        Ipv4Addr::new(10, 1, 1, 1),
        Ipv4Addr::new(10, 2, 2, 2),
        12345,
        80,
        64,
    );
    let inner_meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: inner_l3 as u16,
        l4_offset: (inner_l3 + 20) as u16,
        pkt_len: inner_frame.len() as u16,
        ..Default::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 50,
            tx_ifindex: 10,
            tunnel_endpoint_id: 1,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            neighbor_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 1500,
            outer_egress_ifindex: 10,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let enc0 = crate::afxdp::gre::encapsulate_native_gre_frame(&inner_frame, inner_meta, &decision, &state).unwrap();
    let enc1 = crate::afxdp::gre::encapsulate_native_gre_frame(&inner_frame, inner_meta, &decision, &state).unwrap();
    let flip = |src: &[u8]| -> (Vec<u8>, UserspaceDpMeta) {
        let mut rx = src.to_vec();
        rx[14 + 12..14 + 16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 2).octets());
        rx[14 + 16..14 + 20].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 1).octets());
        rx[14 + 10] = 0;
        rx[14 + 11] = 0;
        let csum = crate::afxdp::frame::checksum::checksum16(&rx[14..34]);
        rx[14 + 10..14 + 12].copy_from_slice(&csum.to_be_bytes());
        let meta = UserspaceDpMeta {
            ingress_ifindex: 10,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_GRE,
            l3_offset: 14,
            l4_offset: 34,
            pkt_len: rx.len() as u16,
            ..Default::default()
        };
        (rx, meta)
    };
    let (rx0, m0) = flip(&enc0);
    let (rx1, m1) = flip(&enc1);

    // An ACL-denied outer GRE packet carrying seq 1 MUST NOT advance rx_expected_seq.
    let mut reassembler = crate::afxdp::gre_reassembly::GreReassembler::new();
    let mut deny_all = |_: &[u8], _: UserspaceDpMeta| false;
    let stage_denied = crate::afxdp::poll_stages::stage_native_gre_decap(
        &rx1,
        m1,
        &state,
        &mut reassembler,
        1_000,
        &mut deny_all,
    );
    assert!(matches!(
        stage_denied,
        crate::afxdp::poll_stages::GreDecapStage::FilterDropped
    ));

    // Legitimate seq 0 must STILL be accepted (proving denied seq 1 did not poison window).
    let mut allow_all = |_: &[u8], _: UserspaceDpMeta| true;
    let stage_ok = crate::afxdp::poll_stages::stage_native_gre_decap(
        &rx0,
        m0,
        &state,
        &mut reassembler,
        2_000,
        &mut allow_all,
    );
    assert!(matches!(
        stage_ok,
        crate::afxdp::poll_stages::GreDecapStage::Decapped(..)
    ));

    // Duplicate seq 0 must return terminal GreDecapStage::SeqDropped (NEVER NotGre).
    let stage_dup = crate::afxdp::poll_stages::stage_native_gre_decap(
        &rx0,
        m0,
        &state,
        &mut reassembler,
        3_000,
        &mut allow_all,
    );
    assert!(matches!(
        stage_dup,
        crate::afxdp::poll_stages::GreDecapStage::SeqDropped
    ));
}

#[test]
fn permanent_neighbor_immunity_against_all_dynamic_mutators_19587() {
    let key = (15, IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)));
    let perm_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let spoof_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let map = ShardedNeighborMap::new();
    map.insert_permanent(key, NeighborEntry { mac: perm_mac });
    assert!(map.is_permanent(&key));

    // Dynamic overwrites, removes, and aging MUST all leave the permanent record intact.
    map.insert(key, NeighborEntry { mac: spoof_mac });
    let epoch_gen = std::sync::atomic::AtomicU64::new(1);
    assert!(!map.insert_confirmed_if_unchanged(
        key,
        NeighborEntry { mac: spoof_mac },
        &epoch_gen,
        1
    ));
    assert_eq!(
        map.insert_arp_reply_if_solicited_allows_at(key, NeighborEntry { mac: spoof_mac }, true, 100),
        None
    );
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(key, NeighborEntry { mac: spoof_mac }, true, true, None, 100),
        None
    );
    map.learn_pair_if_changed_at(&[key], NeighborEntry { mac: spoof_mac }, 100);
    assert!(!map.learn_pair_if_absent_or_same_at(&[key], NeighborEntry { mac: spoof_mac }, 100));
    map.mark_kernel_backed_if_confirmed_at(&key, perm_mac, true, 200);
    assert!(map.is_permanent(&key), "mark_kernel_backed must not strip permanent flag");
    assert!(!map.remove_if_present(&key));
    assert!(!map.remove_if_mac_matches(&key, perm_mac));
    assert!(!map.remove_if_mac_matches_unseen_since(&key, perm_mac, u64::MAX));
    assert_eq!(map.age_rx_learned_neighbors(u64::MAX, 1, &FastSet::default()), 0);
    map.bulk_replace_neighbors(&[key], &[(key.0, key.1, NeighborEntry { mac: spoof_mac })]);
    map.bulk_remove_manager_keys(&[key], &FastSet::default());

    assert_eq!(map.get(&key), Some(NeighborEntry { mac: perm_mac }));
    assert!(map.is_permanent(&key));
    assert_eq!(
        crate::afxdp::forwarding_build::fenced_neighbor_mac(None, Some(&map), key, spoof_mac, false),
        perm_mac
    );

    // Authoritative config removal via sync_permanent_neighbors removes it cleanly.
    map.sync_permanent_neighbors(&[]);
    assert!(!map.is_permanent(&key));
    assert_eq!(map.get(&key), None);
}

#[test]
fn wcmp_same_preference_qnh_tiers_do_not_collide_19587() {
    let snapshot = ConfigSnapshot {
        zones: vec![ZoneSnapshot {
            name: "wan".to_string(),
            id: 2,
            ..Default::default()
        }],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "wan".to_string(),
                egress_zone: "wan".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/2".to_string(),
                zone: "wan".to_string(),
                egress_zone: "wan".to_string(),
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 12,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:12".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.3.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        routes: vec![
            // Same prefix + same preference (two metric tiers emitted by Go).
            RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.60.0.0/16".to_string(),
                next_hops: vec![
                    "192.0.2.2@ge-0/0/1".to_string(),
                    "192.0.3.2@ge-0/0/2".to_string(),
                ],
                next_hop_weights: vec![3, 1],
                preference: 5,
                ..Default::default()
            },
            RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: "10.60.0.0/16".to_string(),
                next_hops: vec![
                    "192.0.2.3@ge-0/0/1".to_string(),
                    "192.0.3.3@ge-0/0/2".to_string(),
                ],
                next_hop_weights: vec![1, 7],
                preference: 5,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let b0 = state
        .parity
        .wcmp_v4_at("inet.0", 0)
        .expect("tier 0 WCMP buckets must exist");
    let b1 = state
        .parity
        .wcmp_v4_at("inet.0", 1)
        .expect("tier 1 WCMP buckets must exist");
    let t0_nh0 = b0.as_slice().iter().filter(|&&i| i == 0).count();
    let t1_nh0 = b1.as_slice().iter().filter(|&&i| i == 0).count();
    assert_eq!(t0_nh0, 192, "tier 0 (3:1) must keep 192/256 slots for nh0");
    assert_eq!(t1_nh0, 32, "tier 1 (1:7) must keep 32/256 slots for nh0 without colliding");
}

#[test]
fn loopback_lt_end_to_end_intercept_meta_refresh_and_guards_19587() {
    crate::afxdp::loopback_pair::clear_worker_loopback_reinject_for_test();
    let snapshot = ConfigSnapshot {
        zones: vec![
            ZoneSnapshot { name: "z_a".to_string(), id: 1, ..Default::default() },
            ZoneSnapshot { name: "z_b".to_string(), id: 2, ..Default::default() },
        ],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "z_a".to_string(),
                egress_zone: "z_a".to_string(),
                routing_instance: "vrf-a".to_string(),
                routing_domain: 1,
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.1.0.1/24".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "lt-0/0/0.1".to_string(),
                is_unit: Some(true),
                zone: "z_a".to_string(),
                egress_zone: "z_a".to_string(),
                routing_instance: "vrf-a".to_string(),
                routing_domain: 1,
                linux_name: "lt-0-0-0.1".to_string(),
                ifindex: 1_000_001,
                peer_ifindex: 1_000_002,
                peer_interface: "lt-0/0/0.2".to_string(),
                mtu: 1400,
                redundancy_group: 1,
                hardware_addr: "02:4c:54:00:00:01".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.200.0.1/30".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "lt-0/0/0.2".to_string(),
                is_unit: Some(true),
                zone: "z_b".to_string(),
                egress_zone: "z_b".to_string(),
                routing_instance: "vrf-b".to_string(),
                routing_domain: 2,
                linux_name: "lt-0-0-0.2".to_string(),
                ifindex: 1_000_002,
                peer_ifindex: 1_000_001,
                peer_interface: "lt-0/0/0.1".to_string(),
                mtu: 1400,
                redundancy_group: 1,
                hardware_addr: "02:4c:54:00:00:02".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.200.0.2/30".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let (frame, l3) = make_ipv4_tcp_frame(
        [0x02, 0, 0, 0, 0, 0x11],
        [0x00, 0x11, 0x11, 0x11, 0x11, 0x11],
        None,
        None,
        Ipv4Addr::new(10, 1, 0, 10),
        Ipv4Addr::new(10, 2, 0, 50),
        50000,
        443,
        64,
    );
    // Deliberately stamp FABRIC_INGRESS_FLAG (0x80) and stale ingress VLAN/DSCP
    // to prove prepare_loopback_peer_reinject clears 0x80 BEFORE build (so TTL
    // decrements) and refreshes ALL peer_meta fields.
    let src_meta = UserspaceDpMeta {
        ingress_ifindex: 11,
        ingress_vlan_id: 100,
        ingress_vlan_present: 1,
        ingress_pcp: 5,
        dscp_rewrite: 46,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: l3 as u16,
        l4_offset: (l3 + 20) as u16,
        pkt_len: frame.len() as u16,
        meta_flags: crate::afxdp::icmp::FABRIC_INGRESS_FLAG,
        ..Default::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 1_000_001,
            tx_ifindex: 1_000_001,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2))),
            neighbor_mac: Some([0x02, 0x4c, 0x54, 0x00, 0x00, 0x02]),
            src_mac: Some([0x02, 0x4c, 0x54, 0x00, 0x00, 0x01]),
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

    // HA inactive RG must drop.
    let empty_rgs = ForwardingActiveRgs::new();
    let ha_drop = crate::afxdp::loopback_pair::prepare_loopback_peer_reinject(
        &state,
        &frame,
        src_meta,
        &decision,
        0,
        Some(&empty_rgs),
    );
    assert!(matches!(
        ha_drop,
        crate::afxdp::loopback_pair::LoopbackTransitOutcome::DroppedHaInactive
    ));

    // Active RG succeeds, decrements TTL 64 -> 63 despite FABRIC_INGRESS_FLAG,
    // encodes LOOPBACK_REINJECT_INGRESS_FLAG | 1, and refreshes peer metadata.
    let mut active_rgs = ForwardingActiveRgs::new();
    active_rgs.insert(1);
    let ok = crate::afxdp::loopback_pair::prepare_loopback_peer_reinject(
        &state,
        &frame,
        src_meta,
        &decision,
        0,
        Some(&active_rgs),
    );
    let crate::afxdp::loopback_pair::LoopbackTransitOutcome::Reinject(next) = ok else {
        panic!("expected Reinject, got {ok:?}");
    };
    assert_eq!(next.frame[14 + 8], 63, "TTL must decrement even when src_meta had FABRIC_INGRESS_FLAG");
    assert_eq!(next.meta.ingress_ifindex, 1_000_002);
    assert_eq!(next.meta.ingress_vlan_id, 0);
    assert_eq!(next.meta.ingress_vlan_present, 0);
    assert_eq!(next.meta.ingress_pcp, 0);
    assert_eq!(next.meta.dscp_rewrite, 0);
    assert_eq!(next.meta.ingress_zone, 2);
    assert_eq!(next.meta.flow_src_addr[..4], [10, 1, 0, 10]);
    assert_eq!(next.meta.flow_dst_addr[..4], [10, 2, 0, 50]);
    assert_eq!(next.meta.flow_src_port, 50000);
    assert_eq!(next.meta.flow_dst_port, 443);
    assert_eq!(next.meta.payload_offset, 54);
    assert_eq!(
        next.meta.meta_flags,
        crate::afxdp::loopback_pair::LOOPBACK_REINJECT_INGRESS_FLAG | 1
    );
    assert_eq!(
        crate::afxdp::loopback_pair::loopback_hops_from_meta_flags(next.meta.meta_flags),
        1
    );
    crate::afxdp::cos::redirect_pool::recycle(next.frame);
}

#[test]
fn loopback_lt_real_poll_and_dispatch_inter_vrf_transit_19587() {
    crate::afxdp::loopback_pair::clear_worker_loopback_reinject_for_test();
    let vrf_a_domain = crate::session::install_table_identity("vrf-a").0;
    let vrf_b_domain = crate::session::install_table_identity("vrf-b").0;
    let snapshot = ConfigSnapshot {
        default_policy: "permit".to_string(),
        zones: vec![
            ZoneSnapshot { name: "z_a".to_string(), id: 1, ..Default::default() },
            ZoneSnapshot { name: "z_b".to_string(), id: 2, ..Default::default() },
        ],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/1".to_string(),
                zone: "z_a".to_string(),
                egress_zone: "z_a".to_string(),
                routing_instance: "vrf-a".to_string(),
                routing_domain: vrf_a_domain,
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 11,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:11".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.1.0.1/24".to_string(),
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "lt-0/0/0.1".to_string(),
                is_unit: Some(true),
                zone: "z_a".to_string(),
                egress_zone: "z_a".to_string(),
                routing_instance: "vrf-a".to_string(),
                routing_domain: vrf_a_domain,
                linux_name: "lt-0-0-0.1".to_string(),
                ifindex: 1_000_001,
                peer_ifindex: 1_000_002,
                peer_interface: "lt-0/0/0.2".to_string(),
                mtu: 1500,
                hardware_addr: "02:4c:54:00:00:01".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.200.0.1/30".to_string(),
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "lt-0/0/0.2".to_string(),
                is_unit: Some(true),
                zone: "z_b".to_string(),
                egress_zone: "z_b".to_string(),
                routing_instance: "vrf-b".to_string(),
                routing_domain: vrf_b_domain,
                linux_name: "lt-0-0-0.2".to_string(),
                ifindex: 1_000_002,
                peer_ifindex: 1_000_001,
                peer_interface: "lt-0/0/0.1".to_string(),
                mtu: 1500,
                hardware_addr: "02:4c:54:00:00:02".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.200.0.2/30".to_string(),
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/2".to_string(),
                zone: "z_b".to_string(),
                egress_zone: "z_b".to_string(),
                routing_instance: "vrf-b".to_string(),
                routing_domain: vrf_b_domain,
                linux_name: "ge-0-0-2".to_string(),
                ifindex: 12,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:12".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.2.0.1/24".to_string(),
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        routes: vec![RouteSnapshot {
            table: "vrf-a.inet.0".to_string(),
            family: "inet".to_string(),
            destination: "10.2.0.0/24".to_string(),
            next_hops: vec!["10.200.0.2@lt-0/0/0.1".to_string()],
            preference: 5,
            ..Default::default()
        }],
        neighbors: vec![NeighborSnapshot {
            interface: "ge-0-0-2".to_string(),
            ifindex: 12,
            family: "inet".to_string(),
            ip: "10.2.0.50".to_string(),
            mac: "00:bb:cc:dd:ee:50".to_string(),
            state: "permanent".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 12, 0),
    ];
    bindings[0].interface = Arc::<str>::from("ge-0/0/1");
    bindings[1].interface = Arc::<str>::from("ge-0/0/2");
    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let shared_sessions = Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let rg_epochs: [AtomicU32; MAX_RG_EPOCHS] = std::array::from_fn(|_| AtomicU32::new(0));
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = BTreeMap::new();
    let mut screen = ScreenState::new();
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let active_rgs = ForwardingActiveRgs::new();

    // Stage a real SYN packet on ge-0/0/1 (vrf-a) -> 10.2.0.50 (vrf-b via lt-*).
    let (frame, l3) = make_ipv4_tcp_frame(
        [0x02, 0, 0, 0, 0, 0x11],
        [0x00, 0x11, 0x11, 0x11, 0x11, 0x11],
        None,
        None,
        Ipv4Addr::new(10, 1, 0, 10),
        Ipv4Addr::new(10, 2, 0, 50),
        50000,
        443,
        64,
    );
    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: 0x02,
        l3_offset: l3 as u16,
        l4_offset: (l3 + 20) as u16,
        payload_offset: (l3 + 40) as u16,
        pkt_len: frame.len() as u16,
        config_generation: 1,
        fib_generation: 1,
        ..Default::default()
    };
    meta.flow_src_addr[..4].copy_from_slice(&[10, 1, 0, 10]);
    meta.flow_dst_addr[..4].copy_from_slice(&[10, 2, 0, 50]);
    meta.flow_src_port = 50000;
    meta.flow_dst_port = 443;
    crate::afxdp::tests_support::LiveTunnelAllocHarness::stage(&mut bindings, 0, &frame, meta);

    let mut run_real_pass = |bindings: &mut [BindingWorker],
                             avail: u32|
     -> (
        Option<Vec<u8>>,
        BatchCounters,
        DebugPollCounters,
        usize,
        Option<(i32, ForwardingDisposition)>,
    ) {
        let (left, rest) = bindings.split_at_mut(0);
        let (binding, right) = rest.split_first_mut().unwrap();
        let ident = binding.identity();
        let area_handle = UmemAreaHandle::from_umem(&binding.umem);
        let worker_ctx = WorkerContext {
            pptp_control: &pptp_control,
            ident: &ident,
            binding_lookup: &binding_lookup,
            mirror_targets: &mirror_targets,
            forwarding: &state,
            ha_state: &ha_state,
            forwarding_active_rgs: &active_rgs,
            dynamic_neighbors: &dynamic_neighbors,
            neighbor_resolver: None,
            shared_sessions: &shared_sessions,
            shared_nat_sessions: &shared_nat_sessions,
            shared_forward_wire_sessions: &shared_forward_wire_sessions,
            shared_owner_rg_indexes: &shared_owner_rg_indexes,
            ike_exchanges: &ike_exchanges,
            slow_path: None,
            event_stream: None,
            local_tunnel_deliveries: &local_tunnel_deliveries,
            recent_exceptions: &recent_exceptions,
            last_resolution: &last_resolution,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            rg_epochs: &rg_epochs,
            cold_path_sample_mask: 0xff,
        };
        let mut batch = BatchCounters::default();
        let mut dbg = DebugPollCounters::default();
        let mut telemetry = TelemetryContext {
            dbg: &mut dbg,
            counters: &mut batch,
        };
        crate::afxdp::poll_descriptor::poll_binding_process_descriptor_with_injection(
            binding,
            0,
            left,
            right,
            &area_handle,
            avail,
            None,
            &mut sessions,
            &mut screen,
            ValidationState {
                snapshot_installed: true,
                config_generation: 1,
                fib_generation: 1,
                neighbor_generation: 0,
            },
            123_000_000_000,
            123,
            0,
            0,
            -1,
            -1,
            &worker_ctx,
            &mut telemetry,
        );
        let mut pending_forwards = core::mem::take(&mut binding.scratch.scratch_forwards);
        let pending_count = pending_forwards.len();
        let pending_egress = pending_forwards
            .first()
            .map(|r| (r.decision.resolution.egress_ifindex, r.decision.resolution.disposition));
        let mut post_recycles = core::mem::take(&mut binding.scratch.scratch_post_recycles);
        let ingress_live_ptr = &*binding.live as *const BindingLiveState;
        crate::afxdp::tx::dispatch::enqueue_pending_forwards_with_dynamic(
            left,
            0,
            binding,
            right,
            &binding_lookup,
            &mirror_targets,
            &mut pending_forwards,
            &mut post_recycles,
            123_000_000_000,
            &state,
            None,
            &ident,
            unsafe { &*ingress_live_ptr },
            None,
            &local_tunnel_deliveries,
            &recent_exceptions,
            &mut dbg,
            &mut batch,
            0,
            &worker_commands_by_id,
            Some(&dynamic_neighbors),
            Some(&active_rgs),
        );
        binding.scratch.scratch_forwards = pending_forwards;
        binding.scratch.scratch_post_recycles = post_recycles;
        for sibling in right.iter() {
            if let Some(req) = sibling.tx_pipeline.pending_tx_prepared.front() {
                let frame = sibling
                    .umem
                    .area()
                    .slice(req.offset as usize, req.len as usize)
                    .map(|b| b.to_vec());
                return (frame, batch, dbg, pending_count, pending_egress);
            }
            if let Some(req) = sibling.tx_pipeline.pending_tx_local.front() {
                return (Some(req.bytes.to_vec()), batch, dbg, pending_count, pending_egress);
            }
        }
        (None, batch, dbg, pending_count, pending_egress)
    };

    // Pass 1: poll on ge-0/0/1 -> dispatch intercepts lt-0/0/0.1 and queues reinject.
    let (pass1_egress, p1_batch, _p1_dbg, p1_pending, p1_egress_info) =
        run_real_pass(&mut bindings, 1);
    assert!(
        pass1_egress.is_none(),
        "pass 1 must intercept lt-* rather than transmitting directly to physical egress"
    );
    assert!(
        crate::afxdp::loopback_pair::has_worker_loopback_reinject(),
        "pass 1 must enqueue the rewritten frame onto the worker loopback queue (rx={} valid={} fwd_cand={} sess_miss={} sess_create={} dst_mac_drop={} unk_vlan={} screen_drop={} pending={} egress={:?} exceptions={:?} lb_drops={:?} res={:?})",
        p1_batch.rx_packets,
        p1_batch.validated_packets,
        p1_batch.forward_candidate_packets,
        p1_batch.session_misses,
        p1_batch.session_creates,
        p1_batch.dst_mac_dropped,
        p1_batch.unknown_vlan_dropped,
        p1_batch.screen_drops,
        p1_pending,
        p1_egress_info,
        recent_exceptions.lock().unwrap().iter().map(|e| e.reason).collect::<Vec<_>>(),
        crate::afxdp::loopback_pair::loopback_drop_counters(),
        lookup_forwarding_resolution_inner(
            &state,
            None,
            IpAddr::V4(Ipv4Addr::new(10, 2, 0, 50)),
            Some("vrf-a.inet.0"),
        ),
    );

    // Pass 2: real poll_binding_process_descriptor drains lt-0/0/0.2 from the worker
    // loopback queue, traverses vrf-b/z_b WITHOUT hitting #10597 G5 local-only fence,
    // and emits the forwarded frame on physical egress binding 1 (ge-0/0/2).
    let nonlocal_before =
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed);
    let (pass2_egress, p2_batch, p2_dbg, p2_pending, p2_egress_info) =
        run_real_pass(&mut bindings, 0);
    let nonlocal_after =
        crate::afxdp::wg_uncovered_forward::WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed);
    assert_eq!(
        nonlocal_before, nonlocal_after,
        "lt-* inter-VRF transit must NEVER hit #10597 G5 WG_UNCOVERED_NONLOCAL_TOTAL"
    );
    let egress = pass2_egress.unwrap_or_else(|| {
        panic!(
            "pass 2 must emit forwarded frame on physical egress ge-0/0/2 (rx={} valid={} no_route={} policy_deny={} pending={} egress={:?} exceptions={:?})",
            p2_batch.rx_packets,
            p2_batch.validated_packets,
            p2_dbg.no_route,
            p2_dbg.policy_deny,
            p2_pending,
            p2_egress_info,
            recent_exceptions.lock().unwrap().iter().map(|e| e.reason).collect::<Vec<_>>(),
        )
    });
    assert_eq!(&egress[0..6], &[0x00, 0xbb, 0xcc, 0xdd, 0xee, 0x50]);
    assert_eq!(&egress[6..12], &[0x02, 0x00, 0x00, 0x00, 0x00, 0x12]);
    assert_eq!(
        egress[14 + 8], 62,
        "packet traversing ge-0/0/1 -> lt-0/0/0.1 -> lt-0/0/0.2 -> ge-0/0/2 must decrement TTL twice (64 -> 63 -> 62)"
    );

    // TTL=1 packet intercepted on lt-0/0/0.1 must emit ICMPv4 Type 11 Code 0 Time Exceeded.
    let te_before = crate::afxdp::loopback_pair::loopback_drop_counters()
        .time_exceeded_generated
        .load(Ordering::Relaxed);
    let (ttl1_frame, _) = make_ipv4_tcp_frame(
        [0x02, 0, 0, 0, 0, 0x11],
        [0x00, 0x11, 0x11, 0x11, 0x11, 0x11],
        None,
        None,
        Ipv4Addr::new(10, 1, 0, 10),
        Ipv4Addr::new(10, 2, 0, 50),
        50001,
        443,
        1,
    );
    let ttl1_req = crate::afxdp::tests_support::LiveTunnelAllocHarness::live_request(
        &mut bindings,
        0,
        &ttl1_frame,
        meta,
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 1_000_001,
                tx_ifindex: 1_000_001,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2))),
                neighbor_mac: Some([0x02, 0x4c, 0x54, 0x00, 0x00, 0x02]),
                src_mac: Some([0x02, 0x4c, 0x54, 0x00, 0x00, 0x01]),
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        1_000_001,
        0,
    );
    assert!(
        crate::afxdp::loopback_pair::try_intercept_pending_loopback_forward(
            &state,
            &mut bindings[0],
            &ttl1_req,
            None,
        )
    );
    let te_after = crate::afxdp::loopback_pair::loopback_drop_counters()
        .time_exceeded_generated
        .load(Ordering::Relaxed);
    assert_eq!(te_after, te_before + 1, "TTL=1 on lt-* must generate ICMPv4 Time Exceeded");
    let te_pkt = bindings[0]
        .tx_pipeline
        .pending_tx_local
        .pop_back()
        .expect("ICMPv4 Time Exceeded must be queued on ingress binding");
    assert_eq!(te_pkt.bytes[14 + 9], PROTO_ICMP);
    assert_eq!(te_pkt.bytes[14 + 20], 11, "ICMPv4 type must be 11 (Time Exceeded)");
    assert_eq!(te_pkt.bytes[14 + 21], 0, "ICMPv4 code must be 0 (TTL expired in transit)");
}
