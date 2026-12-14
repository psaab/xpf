//! Regression tests for QinQ, GRE, and WCMP dataplane fixes (#19726–#19732).

use super::frame::qinq::{ETHERTYPE_8021AD, ETHERTYPE_8021Q, ETHERTYPE_QINQ_LEGACY};
use super::*;
use crate::{
    ConfigSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceAddressSnapshot,
    InterfaceSnapshot, NeighborSnapshot, RouteSnapshot, TunnelEndpointSnapshot, ZoneSnapshot,
};
use std::net::{IpAddr, Ipv4Addr};

fn make_ipv4_tcp_frame_19726(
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
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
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
    tcp[13] = 0x02;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    let tcp_csum = crate::afxdp::frame::checksum::checksum16_ipv4(src_ip, dst_ip, PROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
    frame.extend_from_slice(&tcp);
    (frame, l3)
}

fn build_gre_over_qinq_snapshot_19726(outer_tpid: u16) -> ConfigSnapshot {
    // Distinct indices: physical parent = 10, synthetic QinQ unit = 100001, GRE tunnel = 50.
    ConfigSnapshot {
        zones: vec![
            ZoneSnapshot {
                name: "trust".to_string(),
                id: 1,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "untrust".to_string(),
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
                zone: "untrust".to_string(),
                linux_name: "ge-0-0-0.100".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 100001,
                parent_ifindex: 10,
                vlan_id: 100,
                inner_vlan_id: 200,
                outer_tpid,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "gr-0/0/0.0".to_string(),
                is_unit: Some(true),
                zone: "trust".to_string(),
                linux_name: "gr-0-0-0".to_string(),
                ifindex: 50,
                tunnel: true,
                tunnel_mode: "gre".to_string(),
                mtu: 1476,
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.255.0.1/30".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        neighbors: vec![NeighborSnapshot {
            ifindex: 100001,
            family: "inet".to_string(),
            ip: "192.0.2.2".to_string(),
            mac: "00:aa:bb:cc:dd:ee".to_string(),
            state: "permanent".to_string(),
            ..Default::default()
        }],
        routes: vec![RouteSnapshot {
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "10.200.0.0/24".to_string(),
            next_hops: vec!["@gr-0-0-0".to_string()],
            preference: 5,
            ..Default::default()
        }],
        tunnel_endpoints: vec![TunnelEndpointSnapshot {
            id: 1,
            interface: "gr-0/0/0.0".to_string(),
            linux_name: "gr-0-0-0".to_string(),
            ifindex: 50,
            mode: "gre".to_string(),
            outer_family: "inet".to_string(),
            source: "192.0.2.1".to_string(),
            destination: "192.0.2.2".to_string(),
            key: 0x1234,
            ttl: 64,
            transport_table: "inet.0".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn gre_encap_over_qinq_uses_outer_egress_ifindex_tags_19726() {
    for &(outer_tpid, label) in &[
        (ETHERTYPE_8021AD, "0x88a8"),
        (ETHERTYPE_QINQ_LEGACY, "0x9100"),
    ] {
        let snapshot = build_gre_over_qinq_snapshot_19726(outer_tpid);
        let state = build_forwarding_state(&snapshot);

        // Full FIB resolution through tunnel + QinQ underlay must preserve all three
        // distinct indices: egress=50 (tunnel), tx=10 (physical parent), outer_egress=100001 (QinQ).
        let resolution =
            lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(10, 200, 0, 42)))
                .resolution;
        assert_eq!(
            resolution.disposition,
            ForwardingDisposition::ForwardCandidate,
            "{label}: expected ForwardCandidate"
        );
        assert_eq!(resolution.egress_ifindex, 50);
        assert_eq!(resolution.tx_ifindex, 10);
        assert_eq!(resolution.outer_egress_ifindex, 100001);
        assert_eq!(resolution.tunnel_endpoint_id, 1);

        let (inner_frame, inner_l3) = make_ipv4_tcp_frame_19726(
            [0x02, 0, 0, 0, 0, 0x50],
            [0x02, 0, 0, 0, 0, 0x99],
            None,
            None,
            Ipv4Addr::new(10, 1, 1, 1),
            Ipv4Addr::new(10, 200, 0, 42),
            12345,
            443,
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
            resolution,
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };

        let encapped = crate::afxdp::gre::encapsulate_native_gre_frame(
            &inner_frame,
            inner_meta,
            &decision,
            &state,
        )
        .expect("GRE over QinQ encap must succeed");

        // Verify 22-byte stacked QinQ L2 header: outer TPID + VID 100 + 0x8100 + VID 200 + 0x0800.
        let tags = crate::afxdp::frame::qinq::parse_ethernet_tags(&encapped)
            .expect("parse outer QinQ tags");
        assert_eq!(
            tags.l3_offset, 22,
            "{label}: outer L2 header must be 22 bytes"
        );
        assert_eq!(tags.outer_tpid, outer_tpid, "{label}: outer TPID mismatch");
        assert_eq!(tags.outer_vlan_id, 100, "{label}: outer VID mismatch");
        assert_eq!(tags.inner_vlan_id, 200, "{label}: inner VID mismatch");
        assert_eq!(
            tags.inner_ethertype, 0x0800,
            "{label}: outer IPv4 ethertype"
        );

        // Outer IPv4 header starts at byte 22; GRE header starts at byte 42.
        assert_eq!(
            encapped[22] >> 4,
            4,
            "{label}: outer IPv4 version at offset 22"
        );
        assert_eq!(encapped[22 + 9], PROTO_GRE, "{label}: outer proto GRE");
        let gre_flags = u16::from_be_bytes([encapped[42], encapped[43]]);
        let gre_proto = u16::from_be_bytes([encapped[44], encapped[45]]);
        let gre_key = u32::from_be_bytes([encapped[46], encapped[47], encapped[48], encapped[49]]);
        assert_eq!(gre_flags, 0x2000, "{label}: GRE K-flag at offset 42");
        assert_eq!(gre_proto, 0x0800, "{label}: GRE inner IPv4 ethertype");
        assert_eq!(gre_key, 0x1234, "{label}: GRE key");
    }
}

#[test]
fn gre_encap_over_ordinary_single_vlan_control_19726() {
    let mut snapshot = build_gre_over_qinq_snapshot_19726(0);
    // Turn unit into an ordinary single-tag 802.1Q VLAN (no inner VID).
    snapshot.interfaces[1].inner_vlan_id = 0;
    snapshot.interfaces[1].outer_tpid = 0;
    let state = build_forwarding_state(&snapshot);

    let resolution =
        lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(10, 200, 0, 42))).resolution;
    assert_eq!(
        resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    let (inner_frame, inner_l3) = make_ipv4_tcp_frame_19726(
        [0x02, 0, 0, 0, 0, 0x50],
        [0x02, 0, 0, 0, 0, 0x99],
        None,
        None,
        Ipv4Addr::new(10, 1, 1, 1),
        Ipv4Addr::new(10, 200, 0, 42),
        12345,
        443,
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
        resolution,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let encapped = crate::afxdp::gre::encapsulate_native_gre_frame(
        &inner_frame,
        inner_meta,
        &decision,
        &state,
    )
    .expect("single-VLAN GRE encap must succeed");
    let tags = crate::afxdp::frame::qinq::parse_ethernet_tags(&encapped).unwrap();
    assert_eq!(tags.l3_offset, 18);
    assert_eq!(tags.outer_tpid, ETHERTYPE_8021Q);
    assert_eq!(tags.outer_vlan_id, 100);
    assert_eq!(tags.inner_vlan_id, 0);
    assert_eq!(tags.inner_ethertype, 0x0800);
}

fn build_vrf_gre_over_qinq_snapshot_19727() -> ConfigSnapshot {
    // Physical parent (10) stays in default table ("").
    // Stacked QinQ unit ge-0/0/0.100 (100001, outer 100 / inner 200) is in VRF "vrf-blue".
    // Sibling stacked QinQ unit ge-0/0/0.101 (100002, outer 100 / inner 201) is in VRF "vrf-red".
    // GRE tunnel endpoint gr-0/0/0.0 (50) serves transport_table "vrf-blue.inet.0".
    ConfigSnapshot {
        zones: vec![
            ZoneSnapshot {
                name: "trust".to_string(),
                id: 1,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "wan-blue".to_string(),
                id: 2,
                host_inbound_configured: true,
                host_inbound_system_services: vec!["gre".to_string()],
                ..Default::default()
            },
            ZoneSnapshot {
                name: "wan-red".to_string(),
                id: 3,
                host_inbound_configured: true,
                host_inbound_system_services: vec!["gre".to_string()],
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
                zone: "wan-blue".to_string(),
                routing_instance: "vrf-blue".to_string(),
                routing_domain: 101,
                linux_name: "ge-0-0-0.100".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 100001,
                parent_ifindex: 10,
                vlan_id: 100,
                inner_vlan_id: 200,
                outer_tpid: ETHERTYPE_8021AD,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.101".to_string(),
                is_unit: Some(true),
                zone: "wan-red".to_string(),
                routing_instance: "vrf-red".to_string(),
                routing_domain: 102,
                linux_name: "ge-0-0-0.101".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 100002,
                parent_ifindex: 10,
                vlan_id: 100,
                inner_vlan_id: 201,
                outer_tpid: ETHERTYPE_8021AD,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.0.2.1/24".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "gr-0/0/0.0".to_string(),
                is_unit: Some(true),
                zone: "trust".to_string(),
                linux_name: "gr-0-0-0".to_string(),
                ifindex: 50,
                tunnel: true,
                tunnel_mode: "gre".to_string(),
                mtu: 1476,
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.255.0.1/30".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        neighbors: vec![NeighborSnapshot {
            ifindex: 100001,
            family: "inet".to_string(),
            ip: "192.0.2.2".to_string(),
            mac: "00:aa:bb:cc:dd:ee".to_string(),
            state: "permanent".to_string(),
            ..Default::default()
        }],
        tunnel_endpoints: vec![TunnelEndpointSnapshot {
            id: 1,
            interface: "gr-0/0/0.0".to_string(),
            linux_name: "gr-0-0-0".to_string(),
            ifindex: 50,
            mode: "gre".to_string(),
            outer_family: "inet".to_string(),
            source: "192.0.2.1".to_string(),
            destination: "192.0.2.2".to_string(),
            key: 0x1234,
            ttl: 64,
            transport_table: "vrf-blue.inet.0".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn build_qinq_gre_rx_frame_19727(
    outer_vid: u16,
    inner_vid: u16,
    outer_src: Ipv4Addr,
    outer_dst: Ipv4Addr,
    gre_key: u32,
) -> (Vec<u8>, UserspaceDpMeta) {
    let (inner_frame, inner_l3) = make_ipv4_tcp_frame_19726(
        [0x02, 0, 0, 0, 0, 0x10],
        [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
        None,
        None,
        Ipv4Addr::new(10, 200, 0, 42),
        Ipv4Addr::new(10, 1, 1, 1),
        443,
        12345,
        64,
    );
    let inner_ip = &inner_frame[inner_l3..];

    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x10]);
    frame.extend_from_slice(&[0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    frame.extend_from_slice(&ETHERTYPE_8021AD.to_be_bytes());
    frame.extend_from_slice(&(outer_vid & 0x0fff).to_be_bytes());
    frame.extend_from_slice(&ETHERTYPE_8021Q.to_be_bytes());
    frame.extend_from_slice(&(inner_vid & 0x0fff).to_be_bytes());
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l3_offset = frame.len();
    assert_eq!(l3_offset, 22);

    let gre_len = 8usize; // flags+proto (4) + key (4)
    let total_len = (20 + gre_len + inner_ip.len()) as u16;
    let mut outer_ip = [0u8; 20];
    outer_ip[0] = 0x45;
    outer_ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    outer_ip[4..6].copy_from_slice(&0x1122u16.to_be_bytes());
    outer_ip[8] = 64;
    outer_ip[9] = PROTO_GRE;
    outer_ip[12..16].copy_from_slice(&outer_src.octets());
    outer_ip[16..20].copy_from_slice(&outer_dst.octets());
    let csum = crate::afxdp::frame::checksum::checksum16(&outer_ip);
    outer_ip[10..12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&outer_ip);

    frame.extend_from_slice(&0x2000u16.to_be_bytes()); // GRE K-bit
    frame.extend_from_slice(&0x0800u16.to_be_bytes()); // Inner IPv4
    frame.extend_from_slice(&gre_key.to_be_bytes());
    frame.extend_from_slice(inner_ip);

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: outer_vid,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_GRE,
        l3_offset: l3_offset as u16,
        l4_offset: (l3_offset + 20) as u16,
        pkt_len: frame.len() as u16,
        ..Default::default()
    };
    (frame, meta)
}

#[test]
fn gre_decap_over_vrf_scoped_qinq_whole_and_fragmented_19727() {
    let snapshot = build_vrf_gre_over_qinq_snapshot_19727();
    let state = build_forwarding_state(&snapshot);
    let mut reassembler = crate::afxdp::gre_reassembly::GreReassembler::new();
    let mut allow_all = |_: &[u8], _: UserspaceDpMeta| true;

    // 1. Valid peer GRE datagram arriving on vrf-blue QinQ unit (outer 100 / inner 200)
    //    must match vrf-blue transport instance and decapsulate onto gr-0/0/0.0 (ifindex 50).
    let (rx_blue, meta_blue) = build_qinq_gre_rx_frame_19727(
        100,
        200,
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        0x1234,
    );
    let stage = crate::afxdp::poll_stages::stage_native_gre_decap(
        &rx_blue,
        meta_blue,
        &state,
        &mut reassembler,
        1_000,
        &mut allow_all,
    );
    match stage {
        crate::afxdp::poll_stages::GreDecapStage::Decapped(inner_meta, _inner_frame) => {
            assert_eq!(inner_meta.ingress_ifindex, 50);
            assert_eq!(inner_meta.addr_family, libc::AF_INET as u8);
            assert_eq!(inner_meta.protocol, PROTO_TCP);
        }
        _ => panic!("expected Decapped for vrf-blue QinQ GRE"),
    }

    // 2. Fragmented outer GRE datagram on vrf-blue QinQ unit: split at 24-byte payload
    //    boundary (covering GRE header + key in head fragment, rest of inner IP in tail).
    let frags = crate::afxdp::outer_frag::fragment_outer_ipv4_frame(&rx_blue, 22, 44)
        .expect("split outer GRE into 2 IPv4 fragments");
    assert_eq!(frags.len(), 2, "expected 2 fragments");
    let head_meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_GRE,
        l3_offset: 22,
        l4_offset: 42,
        pkt_len: frags[0].len() as u16,
        ..Default::default()
    };
    let tail_meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        addr_family: libc::AF_INET as u8,
        protocol: crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
        l3_offset: 22,
        l4_offset: 42,
        pkt_len: frags[1].len() as u16,
        ..Default::default()
    };
    assert!(
        crate::afxdp::gre::outer_head_admits_gre_endpoint(&frags[0], head_meta, &state),
        "vrf-blue QinQ fragment head must be admitted"
    );
    let head_stage = crate::afxdp::poll_stages::stage_native_gre_decap(
        &frags[0],
        head_meta,
        &state,
        &mut reassembler,
        2_000,
        &mut allow_all,
    );
    assert!(matches!(
        head_stage,
        crate::afxdp::poll_stages::GreDecapStage::Buffered
    ));
    let tail_stage = crate::afxdp::poll_stages::stage_native_gre_decap(
        &frags[1],
        tail_meta,
        &state,
        &mut reassembler,
        2_001,
        &mut allow_all,
    );
    match tail_stage {
        crate::afxdp::poll_stages::GreDecapStage::Decapped(inner_meta, _inner_frame) => {
            assert_eq!(inner_meta.ingress_ifindex, 50);
            assert_eq!(inner_meta.protocol, PROTO_TCP);
        }
        _ => panic!("expected Decapped after vrf-blue QinQ GRE reassembly"),
    }

    // 3. Wrong-VRF control: identical GRE tuple/key arriving on vrf-red QinQ unit
    //    (outer 100 / inner 201) MUST be rejected on both whole-datagram and fragment head.
    let (rx_red, meta_red) = build_qinq_gre_rx_frame_19727(
        100,
        201,
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        0x1234,
    );
    let red_stage = crate::afxdp::poll_stages::stage_native_gre_decap(
        &rx_red,
        meta_red,
        &state,
        &mut reassembler,
        3_000,
        &mut allow_all,
    );
    assert!(
        matches!(
            red_stage,
            crate::afxdp::poll_stages::GreDecapStage::NotGre(_)
        ),
        "wrong-VRF QinQ GRE must not decapsulate"
    );
    let red_frags = crate::afxdp::outer_frag::fragment_outer_ipv4_frame(&rx_red, 22, 44).unwrap();
    let red_head_meta = UserspaceDpMeta {
        pkt_len: red_frags[0].len() as u16,
        ..head_meta
    };
    assert!(
        !crate::afxdp::gre::outer_head_admits_gre_endpoint(&red_frags[0], red_head_meta, &state),
        "wrong-VRF QinQ fragment head must be rejected"
    );

    // 4. Unconfigured inner VLAN control (outer 100 / inner 299) must fail closed
    //    rather than falling back to physical parent 10.
    let (rx_unknown, meta_unknown) = build_qinq_gre_rx_frame_19727(
        100,
        299,
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        0x1234,
    );
    let unknown_stage = crate::afxdp::poll_stages::stage_native_gre_decap(
        &rx_unknown,
        meta_unknown,
        &state,
        &mut reassembler,
        4_000,
        &mut allow_all,
    );
    assert!(matches!(
        unknown_stage,
        crate::afxdp::poll_stages::GreDecapStage::NotGre(_)
    ));
}

#[test]
fn gre_outer_input_filter_and_pbr_honor_qinq_logical_unit_19727() {
    // Attach a discard input filter ONLY on the synthetic QinQ unit (100001),
    // with NO filter on the physical parent (10). Before the #19727 fold,
    // `evaluate_non_pbr_input_filter` re-resolved via two-field lookup to parent
    // 10 and returned Accept (fail-open).
    let mut snapshot = build_vrf_gre_over_qinq_snapshot_19727();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "qinq-underlay-deny".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "deny-all".to_string(),
            action: "discard".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.interfaces[1].filter_input_v4 = "qinq-underlay-deny".to_string();
    let state = build_forwarding_state(&snapshot);

    let (rx_blue, meta_blue) = build_qinq_gre_rx_frame_19727(
        100,
        200,
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        0x1234,
    );
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let mut counters = BatchCounters::default();
    let outcome = crate::afxdp::poll_descriptor::filter::enforce_tunnel_outer_input_filter(
        &mut binding.tx_pipeline,
        &state,
        None,
        10,
        &rx_blue,
        meta_blue,
        &mut counters,
        10_000,
    );
    assert!(
        matches!(
            outcome,
            crate::afxdp::poll_descriptor::filter::TunnelOuterInputFilterOutcome::Rejected
        ),
        "QinQ unit discard filter must reject GRE outer frame (never fail open via parent)"
    );

    // Unconfigured inner VLAN (outer 100 / inner 299) MUST fail closed -> Rejected
    // rather than falling back to parent 10 (which has no filter -> NotEvaluated).
    let (rx_unknown, meta_unknown) = build_qinq_gre_rx_frame_19727(
        100,
        299,
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        0x1234,
    );
    let unknown_outcome = crate::afxdp::poll_descriptor::filter::enforce_tunnel_outer_input_filter(
        &mut binding.tx_pipeline,
        &state,
        None,
        10,
        &rx_unknown,
        meta_unknown,
        &mut counters,
        10_001,
    );
    assert!(
        matches!(
            unknown_outcome,
            crate::afxdp::poll_descriptor::filter::TunnelOuterInputFilterOutcome::Rejected
        ),
        "unconfigured QinQ inner VLAN must fail closed -> Rejected"
    );

    // PBR routing-instance filter attached on QinQ unit (100001) must also resolve
    // via frame-aware QinQ lookup rather than falling back to parent 10.
    let mut pbr_snapshot = build_vrf_gre_over_qinq_snapshot_19727();
    pbr_snapshot.filters = vec![FirewallFilterSnapshot {
        name: "qinq-pbr".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "steer-red".to_string(),
            routing_instance: "vrf-red".to_string(),
            action: "accept".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    pbr_snapshot.interfaces[1].filter_input_v4 = "qinq-pbr".to_string();
    let pbr_state = build_forwarding_state(&pbr_snapshot);
    let flow = crate::afxdp::frame::l3_enforcement_flow_from_frame(&rx_blue, meta_blue)
        .expect("outer L3 flow");
    let pbr = crate::afxdp::forwarding::ingress_route_table_override(
        &pbr_state, &rx_blue, meta_blue, &flow, None, None, 10_002, None,
    );
    match pbr {
        crate::afxdp::forwarding::RouteOverride::Table { table, .. } => {
            assert_eq!(
                table.as_str(),
                "vrf-red.inet.0",
                "PBR filter on QinQ synthetic unit must steer to vrf-red.inet.0"
            );
        }
        crate::afxdp::forwarding::RouteOverride::None => panic!(
            "PBR filter on QinQ synthetic unit must match via frame-aware resolution, got None"
        ),
        crate::afxdp::forwarding::RouteOverride::Drop => panic!(
            "PBR filter on QinQ synthetic unit must match via frame-aware resolution, got Drop"
        ),
    }
}

#[test]
fn gre_fragment_reassembly_isolates_qinq_inner_vlans_19727() {
    let snapshot = build_vrf_gre_over_qinq_snapshot_19727();
    let state = build_forwarding_state(&snapshot);
    let mut reassembler = crate::afxdp::gre_reassembly::GreReassembler::new();
    let mut allow_all = |_: &[u8], _: UserspaceDpMeta| true;

    let (rx_blue, _) = build_qinq_gre_rx_frame_19727(
        100,
        200,
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        0x1234,
    );
    let (rx_red, _) = build_qinq_gre_rx_frame_19727(
        100,
        201,
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        0x1234,
    );
    let (rx_unknown, _) = build_qinq_gre_rx_frame_19727(
        100,
        299,
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        0x1234,
    );

    let blue_frags = crate::afxdp::outer_frag::fragment_outer_ipv4_frame(&rx_blue, 22, 44).unwrap();
    let red_frags = crate::afxdp::outer_frag::fragment_outer_ipv4_frame(&rx_red, 22, 44).unwrap();
    let unk_frags =
        crate::afxdp::outer_frag::fragment_outer_ipv4_frame(&rx_unknown, 22, 44).unwrap();
    assert_eq!(blue_frags.len(), 2);

    let mk_meta = |len: usize, is_head: bool| UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        ingress_vlan_present: 1,
        addr_family: libc::AF_INET as u8,
        protocol: if is_head {
            PROTO_GRE
        } else {
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4
        },
        l3_offset: 22,
        l4_offset: 42,
        pkt_len: len as u16,
        ..Default::default()
    };

    // 1. Buffer legitimate vrf-blue (inner 200) head fragment.
    let head = crate::afxdp::poll_stages::stage_native_gre_decap(
        &blue_frags[0],
        mk_meta(blue_frags[0].len(), true),
        &state,
        &mut reassembler,
        1_000,
        &mut allow_all,
    );
    assert!(matches!(
        head,
        crate::afxdp::poll_stages::GreDecapStage::Buffered
    ));

    // 2. Attacker/sibling tail from vrf-red (inner 201) with identical outer tuple + ident
    //    MUST NOT splice into the vrf-blue reassembly entry.
    let cross_vrf_tail = crate::afxdp::poll_stages::stage_native_gre_decap(
        &red_frags[1],
        mk_meta(red_frags[1].len(), false),
        &state,
        &mut reassembler,
        1_001,
        &mut allow_all,
    );
    assert!(
        matches!(
            cross_vrf_tail,
            crate::afxdp::poll_stages::GreDecapStage::Buffered
        ),
        "cross-VRF tail fragment (inner 201) must never splice into inner 200 head"
    );

    // 3. Unconfigured inner VLAN (inner 299) tail MUST fail closed without splicing.
    let unk_tail = crate::afxdp::poll_stages::stage_native_gre_decap(
        &unk_frags[1],
        mk_meta(unk_frags[1].len(), false),
        &state,
        &mut reassembler,
        1_002,
        &mut allow_all,
    );
    assert!(matches!(
        unk_tail,
        crate::afxdp::poll_stages::GreDecapStage::Buffered
    ));

    // 4. Legitimate vrf-blue (inner 200) tail STILL completes reassembly cleanly.
    let legit_tail = crate::afxdp::poll_stages::stage_native_gre_decap(
        &blue_frags[1],
        mk_meta(blue_frags[1].len(), false),
        &state,
        &mut reassembler,
        1_003,
        &mut allow_all,
    );
    match legit_tail {
        crate::afxdp::poll_stages::GreDecapStage::Decapped(inner_meta, _) => {
            assert_eq!(inner_meta.ingress_ifindex, 50);
            assert_eq!(inner_meta.protocol, PROTO_TCP);
        }
        _ => panic!("expected legitimate vrf-blue tail to complete reassembly and decap"),
    }
}

#[test]
fn gre_decap_over_qinq_underlay_clears_outer_logical_override_for_inner_policy_19727() {
    // Outer GRE arrives on stacked QinQ underlay unit ge-0/0/0.100 (zone "wan-blue",
    // vrf-blue) and decapsulates onto gr-0/0/0.0 (zone "trust"). Default policy is
    // DENY and ONLY trust -> egress is permitted (wan-blue -> egress is denied).
    // After Stage 6 decap rebinds `owned_packet_frame`, `qinq_logical_override` MUST
    // be cleared so inner prerouting scope and zone-pair policy attribute to
    // gr-0/0/0.0 ("trust") rather than the stale outer QinQ unit ("wan-blue").
    let mut snapshot = build_vrf_gre_over_qinq_snapshot_19727();
    snapshot.default_policy = "deny".to_string();
    snapshot.zones.push(ZoneSnapshot {
        name: "egress".to_string(),
        id: 4,
        ..Default::default()
    });
    snapshot.interfaces[1].egress_zone = "wan-blue".to_string();
    snapshot.interfaces[2].egress_zone = "wan-red".to_string();
    snapshot.interfaces[3].egress_zone = "trust".to_string();
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/1.0".to_string(),
        is_unit: Some(true),
        zone: "egress".to_string(),
        egress_zone: "egress".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: 20,
        mtu: 1500,
        hardware_addr: "02:00:00:00:00:20".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.1.1.254/24".to_string(),
            scope: 0,
            primary: true,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: 20,
        family: "inet".to_string(),
        ip: "10.1.1.1".to_string(),
        mac: "00:55:66:77:88:99".to_string(),
        state: "permanent".to_string(),
        ..Default::default()
    });
    snapshot.policies.push(crate::PolicyRuleSnapshot {
        name: "allow-gre-trust-to-egress".to_string(),
        from_zone: "trust".to_string(),
        to_zone: "egress".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    });

    let mut state = build_forwarding_state(&snapshot);
    state.publish_epoch = 1;

    let (rx_blue, mut meta_blue) = build_qinq_gre_rx_frame_19727(
        100,
        200,
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        0x1234,
    );
    meta_blue.magic = USERSPACE_META_MAGIC;
    meta_blue.version = USERSPACE_META_VERSION;
    meta_blue.length = std::mem::size_of::<UserspaceDpMeta>() as u16;
    meta_blue.ingress_vlan_present = 1;
    meta_blue.config_generation = 7;
    meta_blue.fib_generation = 9;

    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 10, 0),
        BindingWorker::new_for_mirror_test(1, 0, 20, 0),
    ];
    bindings[0].interface = std::sync::Arc::<str>::from("ge-0/0/0");
    bindings[1].interface = std::sync::Arc::<str>::from("ge-0/0/1");
    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions =
        std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = std::sync::Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
        std::collections::BTreeMap::new(),
    ));
    let recent_exceptions = std::sync::Arc::new(std::sync::Mutex::new(ExceptionEventRing::new()));
    let last_resolution = std::sync::Arc::new(std::sync::Mutex::new(None));
    let pptp_control =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let peer_worker_commands = Vec::new();
    let rg_epochs = std::array::from_fn(|_| std::sync::atomic::AtomicU32::new(0));
    let ha_state = std::collections::BTreeMap::new();
    let mut sessions = SessionTable::new();
    let mut screen = ScreenState::new();

    crate::afxdp::tests_support::LiveTunnelAllocHarness::stage(
        &mut bindings,
        0,
        &rx_blue,
        meta_blue,
    );
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().unwrap();
    let ident = binding.identity();
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);
    let ctx = WorkerContext {
        ident: &ident,
        forwarding: &state,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        ha_state: &ha_state,
        forwarding_active_rgs: &*crate::afxdp::EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        pptp_control: &pptp_control,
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
        1,
        None,
        &mut sessions,
        &mut screen,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        123_000_000_000,
        123,
        0,
        0,
        -1,
        -1,
        &ctx,
        &mut telemetry,
    );
    assert_eq!(batch.validated_packets, 1, "outer GRE packet must validate");
    assert_eq!(
        dbg.policy_deny, 0,
        "decapped inner packet must not be denied under stale outer QinQ zone wan-blue"
    );
    assert_eq!(
        dbg.forward, 1,
        "decapped inner packet must be permitted and forwarded under gr-0/0/0.0 (trust -> egress)"
    );
    assert!(
        dbg.session_create >= 1,
        "decapped inner flow must be admitted under gr-0/0/0.0 (trust -> egress)"
    );
}

#[test]
fn qinq_admitted_rx_learns_independent_synthetic_unit_neighbors_19728() {
    // Unnumbered physical trunk (ifindex 10) carrying two numbered stacked QinQ
    // units sharing outer VID 100:
    //   - ge-0/0/0.100 (synthetic 100001, outer 100 / inner 200, vrf-a, 10.1.0.1/24)
    //   - ge-0/0/0.101 (synthetic 100002, outer 100 / inner 201, vrf-b, 10.1.0.1/24)
    // No preconfigured static or dynamic neighbors exist.
    let snapshot = ConfigSnapshot {
        zones: vec![
            ZoneSnapshot {
                name: "zone-a".to_string(),
                id: 1,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "zone-b".to_string(),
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
                zone: "zone-a".to_string(),
                routing_instance: "vrf-a".to_string(),
                routing_domain: 201,
                linux_name: "ge-0-0-0.100".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 100001,
                parent_ifindex: 10,
                vlan_id: 100,
                inner_vlan_id: 200,
                outer_tpid: ETHERTYPE_8021AD,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.1.0.1/24".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.101".to_string(),
                is_unit: Some(true),
                zone: "zone-b".to_string(),
                routing_instance: "vrf-b".to_string(),
                routing_domain: 202,
                linux_name: "ge-0-0-0.101".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 100002,
                parent_ifindex: 10,
                vlan_id: 100,
                inner_vlan_id: 201,
                outer_tpid: ETHERTYPE_8021AD,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.1.0.1/24".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let mut state = build_forwarding_state(&snapshot);
    state.publish_epoch = 1;
    let dynamic_neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let host_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 50));
    let off_link_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    let mac_a = [0x00, 0x11, 0x22, 0x33, 0x44, 0xa1];
    let mac_b = [0x00, 0x11, 0x22, 0x33, 0x44, 0xb2];

    // Before learning: both VRF return lookups must be MissingNeighbor.
    let pre_a = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &dynamic_neighbors,
        host_ip,
        Some("vrf-a.inet.0"),
    );
    assert_eq!(
        pre_a.resolution.disposition,
        ForwardingDisposition::MissingNeighbor
    );
    let pre_b = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &dynamic_neighbors,
        host_ip,
        Some("vrf-b.inet.0"),
    );
    assert_eq!(
        pre_b.resolution.disposition,
        ForwardingDisposition::MissingNeighbor
    );

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: 22,
        l4_offset: 42,
        ..Default::default()
    };
    let mut dedup = LearnedNeighborDedup::default();

    // Post-admission learn on inner 200 (synthetic 100001) teaches (100001, 10.1.0.50) -> mac_a.
    let out_a =
        crate::afxdp::neighbor_dispatch::learn_dynamic_neighbor_after_admission_ref_with_logical(
            &meta,
            Some(100001),
            host_ip,
            mac_a,
            1_000_000,
            &mut dedup,
            &state,
            &dynamic_neighbors,
        );
    assert_eq!(
        out_a,
        crate::afxdp::neighbor_dispatch::PostAdmissionNeighborLearnOutcome::Learned
    );

    // Post-admission learn on inner 201 (synthetic 100002) with the SAME outer VID 100 and
    // overlapping host IP must NOT collide in dedup or on parent ifindex 10.
    let out_b =
        crate::afxdp::neighbor_dispatch::learn_dynamic_neighbor_after_admission_ref_with_logical(
            &meta,
            Some(100002),
            host_ip,
            mac_b,
            1_000_001,
            &mut dedup,
            &state,
            &dynamic_neighbors,
        );
    assert_eq!(
        out_b,
        crate::afxdp::neighbor_dispatch::PostAdmissionNeighborLearnOutcome::Learned
    );

    // Off-link source arriving on inner 200 must be rejected as OffLink.
    let out_off =
        crate::afxdp::neighbor_dispatch::learn_dynamic_neighbor_after_admission_ref_with_logical(
            &meta,
            Some(100001),
            off_link_ip,
            [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x01],
            1_000_002,
            &mut dedup,
            &state,
            &dynamic_neighbors,
        );
    assert_eq!(
        out_off,
        crate::afxdp::neighbor_dispatch::PostAdmissionNeighborLearnOutcome::OffLink
    );

    // Parent key (10, host_ip) must NOT be populated; each synthetic unit holds its own MAC.
    assert!(
        dynamic_neighbors.get(&(10, host_ip)).is_none(),
        "physical parent key must remain unpopulated for QinQ units"
    );
    assert_eq!(
        dynamic_neighbors.get(&(100001, host_ip)).map(|e| e.mac),
        Some(mac_a)
    );
    assert_eq!(
        dynamic_neighbors.get(&(100002, host_ip)).map(|e| e.mac),
        Some(mac_b)
    );

    // Connected return lookups resolve independently to ForwardCandidate with distinct MACs.
    let post_a = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &dynamic_neighbors,
        host_ip,
        Some("vrf-a.inet.0"),
    );
    assert_eq!(
        post_a.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(post_a.resolution.egress_ifindex, 100001);
    assert_eq!(post_a.resolution.neighbor_mac, Some(mac_a));

    let post_b = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &dynamic_neighbors,
        host_ip,
        Some("vrf-b.inet.0"),
    );
    assert_eq!(
        post_b.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(post_b.resolution.egress_ifindex, 100002);
    assert_eq!(post_b.resolution.neighbor_mac, Some(mac_b));

    // Also verify the pre-policy live-frame path (`learn_dynamic_neighbor_from_packet_with_logical`)
    // teaches a second host IP on inner 201 from raw QinQ frame bytes.
    let host_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 60));
    let mac_b2 = [0x00, 0x11, 0x22, 0x33, 0x44, 0xb9];
    let (frame_b2, l3_b2) = make_ipv4_tcp_frame_19726(
        [0x02, 0, 0, 0, 0, 0x10],
        mac_b2,
        Some((ETHERTYPE_8021AD, 100)),
        Some(201),
        Ipv4Addr::new(10, 1, 0, 60),
        Ipv4Addr::new(10, 2, 0, 10),
        40000,
        443,
        64,
    );
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame_b2.len())
        .expect("umem slice")
        .copy_from_slice(&frame_b2);
    let desc = XdpDesc {
        addr: 0,
        len: frame_b2.len() as u32,
        options: 0,
    };
    let meta_b2 = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: l3_b2 as u16,
        l4_offset: (l3_b2 + 20) as u16,
        pkt_len: frame_b2.len() as u16,
        ..Default::default()
    };
    learn_dynamic_neighbor_from_packet_with_logical(
        &area,
        desc,
        meta_b2,
        Some(100002),
        host_ip_2,
        2_000_000,
        &mut dedup,
        &state,
        &dynamic_neighbors,
    );
    assert_eq!(
        dynamic_neighbors.get(&(100002, host_ip_2)).map(|e| e.mac),
        Some(mac_b2)
    );
    assert!(dynamic_neighbors.get(&(10, host_ip_2)).is_none());

    // Caller-side wiring check for `poll_stages::stage_parse_flow_and_learn`:
    // exercise the actual stage with caller-supplied `qinq_logical_override` for
    // two hosts sharing outer VID 100 on unnumbered parent 10.
    let host_ip_3a = Ipv4Addr::new(10, 1, 0, 71);
    let host_ip_3b = Ipv4Addr::new(10, 1, 0, 72);
    let mac_3a = [0x00, 0x11, 0x22, 0x33, 0x44, 0xc1];
    let mac_3b = [0x00, 0x11, 0x22, 0x33, 0x44, 0xc2];
    let (frame_3a, l3_3a) = make_ipv4_tcp_frame_19726(
        [0x02, 0, 0, 0, 0, 0x10],
        mac_3a,
        Some((ETHERTYPE_8021AD, 100)),
        Some(200),
        host_ip_3a,
        Ipv4Addr::new(10, 2, 0, 10),
        41000,
        443,
        64,
    );
    let (frame_3b, l3_3b) = make_ipv4_tcp_frame_19726(
        [0x02, 0, 0, 0, 0, 0x10],
        mac_3b,
        Some((ETHERTYPE_8021AD, 100)),
        Some(201),
        host_ip_3b,
        Ipv4Addr::new(10, 2, 0, 10),
        41001,
        443,
        64,
    );
    let mut area_stage = MmapArea::new(4096).expect("mmap");
    let binding_lookup = WorkerBindingLookup::default();
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = std::collections::BTreeMap::new();
    let pptp_control =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions =
        std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = std::sync::Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
        std::collections::BTreeMap::new(),
    ));
    let recent_exceptions = std::sync::Arc::new(std::sync::Mutex::new(ExceptionEventRing::new()));
    let last_resolution = std::sync::Arc::new(std::sync::Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: std::sync::Arc::<str>::from("ge-0-0-0"),
        ifindex: 10,
    };
    let rg_epochs = std::array::from_fn(|_| std::sync::atomic::AtomicU32::new(0));
    let worker_ctx = WorkerContext {
        ident: &ident,
        forwarding: &state,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        ha_state: &ha_state,
        forwarding_active_rgs: &*crate::afxdp::EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        pptp_control: &pptp_control,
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

    area_stage
        .slice_mut(0, frame_3a.len())
        .unwrap()
        .copy_from_slice(&frame_3a);
    let desc_3a = XdpDesc {
        addr: 0,
        len: frame_3a.len() as u32,
        options: 0,
    };
    let meta_3a = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: l3_3a as u16,
        l4_offset: (l3_3a + 20) as u16,
        pkt_len: frame_3a.len() as u16,
        ..Default::default()
    };
    let parsed_3a = crate::afxdp::poll_stages::stage_parse_flow_and_learn(
        &area_stage,
        desc_3a,
        &frame_3a,
        meta_3a,
        Some(100001),
        true,
        3_000_000,
        &mut dedup,
        &worker_ctx,
        None,
    );
    assert!(parsed_3a.is_some());

    area_stage
        .slice_mut(0, frame_3b.len())
        .unwrap()
        .copy_from_slice(&frame_3b);
    let desc_3b = XdpDesc {
        addr: 0,
        len: frame_3b.len() as u32,
        options: 0,
    };
    let meta_3b = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: l3_3b as u16,
        l4_offset: (l3_3b + 20) as u16,
        pkt_len: frame_3b.len() as u16,
        ..Default::default()
    };
    let parsed_3b = crate::afxdp::poll_stages::stage_parse_flow_and_learn(
        &area_stage,
        desc_3b,
        &frame_3b,
        meta_3b,
        Some(100002),
        true,
        3_000_001,
        &mut dedup,
        &worker_ctx,
        None,
    );
    assert!(parsed_3b.is_some());

    assert_eq!(
        dynamic_neighbors
            .get(&(100001, IpAddr::V4(host_ip_3a)))
            .map(|e| e.mac),
        Some(mac_3a)
    );
    assert_eq!(
        dynamic_neighbors
            .get(&(100002, IpAddr::V4(host_ip_3b)))
            .map(|e| e.mac),
        Some(mac_3b)
    );
    assert!(
        dynamic_neighbors
            .get(&(10, IpAddr::V4(host_ip_3a)))
            .is_none()
    );
    assert!(
        dynamic_neighbors
            .get(&(10, IpAddr::V4(host_ip_3b)))
            .is_none()
    );

    // End-to-end caller-side test through `poll_binding_process_descriptor_with_injection`:
    // exercises slow-path admission (`poll_descriptor/mod.rs`), `stage_parse_flow_and_learn`
    // (`poll_stages.rs`), AND established flow-cache hit re-learning
    // (`poll_descriptor/flow_cache_hit.rs`) across two inner VLANs sharing outer VID 100
    // on an unnumbered parent trunk.
    let e2e_snapshot = ConfigSnapshot {
        default_policy: "permit".to_string(),
        zones: vec![
            ZoneSnapshot {
                name: "qinq-a".to_string(),
                id: 1,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "qinq-b".to_string(),
                id: 2,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "egress".to_string(),
                id: 3,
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
                zone: "qinq-a".to_string(),
                egress_zone: "qinq-a".to_string(),
                linux_name: "ge-0-0-0.100".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 100001,
                parent_ifindex: 10,
                vlan_id: 100,
                inner_vlan_id: 200,
                outer_tpid: ETHERTYPE_8021AD,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.11.0.1/24".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.101".to_string(),
                is_unit: Some(true),
                zone: "qinq-b".to_string(),
                egress_zone: "qinq-b".to_string(),
                linux_name: "ge-0-0-0.101".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 100002,
                parent_ifindex: 10,
                vlan_id: 100,
                inner_vlan_id: 201,
                outer_tpid: ETHERTYPE_8021AD,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.12.0.1/24".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/1.0".to_string(),
                is_unit: Some(true),
                zone: "egress".to_string(),
                egress_zone: "egress".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex: 20,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:20".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.99.0.1/24".to_string(),
                    scope: 0,
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        neighbors: vec![NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex: 20,
            family: "inet".to_string(),
            ip: "10.99.0.10".to_string(),
            mac: "00:55:66:77:88:99".to_string(),
            state: "permanent".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut e2e_state = build_forwarding_state(&e2e_snapshot);
    e2e_state.publish_epoch = 2;
    let e2e_neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let mut e2e_bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 10, 0),
        BindingWorker::new_for_mirror_test(1, 0, 20, 0),
    ];
    e2e_bindings[0].interface = std::sync::Arc::<str>::from("ge-0/0/0");
    e2e_bindings[1].interface = std::sync::Arc::<str>::from("ge-0/0/1");
    let e2e_binding_lookup = WorkerBindingLookup::from_bindings(&e2e_bindings);
    let mut e2e_sessions = SessionTable::new();
    let mut e2e_screen = ScreenState::new();
    let e2e_ha = std::collections::BTreeMap::new();

    let ip_a = Ipv4Addr::new(10, 11, 0, 50);
    let ip_b = Ipv4Addr::new(10, 12, 0, 50);
    let dst_ip = Ipv4Addr::new(10, 99, 0, 10);
    let e2e_mac_a = [0x00, 0xaa, 0x11, 0x22, 0x33, 0x01];
    let e2e_mac_b = [0x00, 0xbb, 0x11, 0x22, 0x33, 0x02];
    let (pkt_a, l3_a) = make_ipv4_tcp_frame_19726(
        [0x02, 0, 0, 0, 0, 0x10],
        e2e_mac_a,
        Some((ETHERTYPE_8021AD, 100)),
        Some(200),
        ip_a,
        dst_ip,
        42000,
        443,
        64,
    );
    let (pkt_b, l3_b) = make_ipv4_tcp_frame_19726(
        [0x02, 0, 0, 0, 0, 0x10],
        e2e_mac_b,
        Some((ETHERTYPE_8021AD, 100)),
        Some(201),
        ip_b,
        dst_ip,
        42001,
        443,
        64,
    );
    let mk_e2e_meta = |len: usize, l3: usize, src: Ipv4Addr, sport: u16| {
        let mut m = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            ingress_ifindex: 10,
            ingress_vlan_id: 100,
            ingress_vlan_present: 1,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            tcp_flags: 0x02,
            l3_offset: l3 as u16,
            l4_offset: (l3 + 20) as u16,
            payload_offset: (l3 + 40) as u16,
            pkt_len: len as u16,
            config_generation: 7,
            fib_generation: 9,
            ..Default::default()
        };
        m.flow_src_addr[..4].copy_from_slice(&src.octets());
        m.flow_dst_addr[..4].copy_from_slice(&dst_ip.octets());
        m.flow_src_port = sport;
        m.flow_dst_port = 443;
        m
    };

    let mut run_e2e = |bindings: &mut [BindingWorker],
                       frame: &[u8],
                       meta: UserspaceDpMeta,
                       now_ns: u64|
     -> (BatchCounters, DebugPollCounters) {
        crate::afxdp::tests_support::LiveTunnelAllocHarness::stage(bindings, 0, frame, meta);
        let (left, rest) = bindings.split_at_mut(0);
        let (binding, right) = rest.split_first_mut().unwrap();
        let b_ident = binding.identity();
        let area_handle = UmemAreaHandle::from_umem(&binding.umem);
        let ctx = WorkerContext {
            ident: &b_ident,
            forwarding: &e2e_state,
            binding_lookup: &e2e_binding_lookup,
            mirror_targets: &mirror_targets,
            ha_state: &e2e_ha,
            forwarding_active_rgs: &*crate::afxdp::EMPTY_FWD_ACTIVE_RGS_16217,
            dynamic_neighbors: &e2e_neighbors,
            neighbor_resolver: None,
            pptp_control: &pptp_control,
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
            1,
            None,
            &mut e2e_sessions,
            &mut e2e_screen,
            ValidationState {
                snapshot_installed: true,
                config_generation: 7,
                fib_generation: 9,
                neighbor_generation: 0,
            },
            now_ns,
            now_ns / 1_000_000_000,
            0,
            0,
            -1,
            -1,
            &ctx,
            &mut telemetry,
        );
        assert_eq!(batch.validated_packets, 1, "packet must validate");
        (batch, dbg)
    };

    // Slow-path admission + flow-cache seed on inner 200 and inner 201.
    let (_batch_a1, dbg_a1) = run_e2e(
        &mut e2e_bindings,
        &pkt_a,
        mk_e2e_meta(pkt_a.len(), l3_a, ip_a, 42000),
        123_000_000_000,
    );
    let (_batch_b1, dbg_b1) = run_e2e(
        &mut e2e_bindings,
        &pkt_b,
        mk_e2e_meta(pkt_b.len(), l3_b, ip_b, 42001),
        123_000_001_000,
    );
    assert!(
        dbg_a1.session_create >= 1 && dbg_a1.forward == 1,
        "inner 200 flow must be admitted and forwarded: rx={} fwd={} create={}",
        dbg_a1.rx,
        dbg_a1.forward,
        dbg_a1.session_create,
    );
    assert!(
        dbg_b1.session_create >= 1 && dbg_b1.forward == 1,
        "inner 201 flow must be admitted and forwarded: rx={} fwd={} create={}",
        dbg_b1.rx,
        dbg_b1.forward,
        dbg_b1.session_create,
    );
    assert_eq!(
        e2e_neighbors
            .get(&(100001, IpAddr::V4(ip_a)))
            .map(|e| e.mac),
        Some(e2e_mac_a),
        "slow-path poll_descriptor must learn inner 200 under synthetic key 100001"
    );
    assert_eq!(
        e2e_neighbors
            .get(&(100002, IpAddr::V4(ip_b)))
            .map(|e| e.mac),
        Some(e2e_mac_b),
        "slow-path poll_descriptor must learn inner 201 under synthetic key 100002"
    );
    assert!(e2e_neighbors.get(&(10, IpAddr::V4(ip_a))).is_none());
    assert!(e2e_neighbors.get(&(10, IpAddr::V4(ip_b))).is_none());

    // Remove synthetic entries (bumping shard epochs) and replay both flows through
    // the established flow-cache hit path (`flow_cache_hit.rs`) to prove it re-learns
    // under the synthetic unit keys too.
    e2e_neighbors.remove(&(100001, IpAddr::V4(ip_a)));
    e2e_neighbors.remove(&(100002, IpAddr::V4(ip_b)));
    e2e_bindings[0].last_learned_neighbor = LearnedNeighborDedup::default();
    let (batch_a2, dbg_a2) = run_e2e(
        &mut e2e_bindings,
        &pkt_a,
        mk_e2e_meta(pkt_a.len(), l3_a, ip_a, 42000),
        123_000_002_000,
    );
    let (batch_b2, dbg_b2) = run_e2e(
        &mut e2e_bindings,
        &pkt_b,
        mk_e2e_meta(pkt_b.len(), l3_b, ip_b, 42001),
        123_000_003_000,
    );
    assert_eq!(
        dbg_a2.session_hit, 1,
        "inner 200 replay must hit established flow: hit={} miss={} bc_hits={}",
        dbg_a2.session_hit, dbg_a2.session_miss, batch_a2.session_hits
    );
    assert_eq!(
        dbg_b2.session_hit, 1,
        "inner 201 replay must hit established flow: hit={} miss={} bc_hits={}",
        dbg_b2.session_hit, dbg_b2.session_miss, batch_b2.session_hits
    );
    assert_eq!(
        e2e_neighbors
            .get(&(100001, IpAddr::V4(ip_a)))
            .map(|e| e.mac),
        Some(e2e_mac_a),
        "flow-cache hit path must re-learn inner 200 under synthetic key 100001"
    );
    assert_eq!(
        e2e_neighbors
            .get(&(100002, IpAddr::V4(ip_b)))
            .map(|e| e.mac),
        Some(e2e_mac_b),
        "flow-cache hit path must re-learn inner 201 under synthetic key 100002"
    );
    assert!(e2e_neighbors.get(&(10, IpAddr::V4(ip_a))).is_none());
    assert!(e2e_neighbors.get(&(10, IpAddr::V4(ip_b))).is_none());
}

#[test]
fn wcmp_256_and_high_fanout_tvd_fallback_19732() {
    let make_candidates = |weights: &[u32]| -> Vec<RouteNextHopV4> {
        weights
            .iter()
            .enumerate()
            .map(|(i, &w)| RouteNextHopV4 {
                ifindex: 10,
                tunnel_endpoint_id: 0,
                next_hop: Some(Ipv4Addr::new(
                    10,
                    ((i >> 16) & 0xff) as u8,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                )),
                weight: w,
                link_down: false,
                logical_interface_id: 0,
            })
            .collect()
    };

    // 1. 256-way weighted route: member 0 weight 255, members 1..255 weight 1 (total 510).
    //    Grows to 512 buckets (TVD = 0.194% <= 1%): heavy member gets 256/512 (50.0%) and
    //    every lightweight member retains >= 1 bucket.
    let mut w256 = vec![1u32; 256];
    w256[0] = 255;
    let c256 = make_candidates(&w256);
    let table256 = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c256);
    assert_eq!(
        table256.len(),
        512,
        "256-way 255:1x255 must grow to 512 buckets"
    );
    let mut bucket_hits = vec![0usize; 256];
    for &idx in table256.as_slice() {
        bucket_hits[idx as usize] += 1;
    }
    assert_eq!(
        bucket_hits[0], 256,
        "heavy 255-weight member must receive 256/512 (50%) buckets, got {}",
        bucket_hits[0]
    );
    for (i, &cnt) in bucket_hits.iter().enumerate().skip(1) {
        assert!(cnt >= 1, "light member {i} must retain >= 1 bucket");
    }

    let mut heavy_selected = 0usize;
    let mut light_selected = 0usize;
    for h in 0..8192u64 {
        let (picked, live) = crate::afxdp::forwarding::select_route_next_hop_with_buckets(
            &c256,
            Some(&table256),
            h.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            |nh| u64::from(u32::from(nh.next_hop.unwrap())),
            |nh| nh.weight,
            |_| true,
            |_| true,
        )
        .expect("live member selected");
        assert!(live);
        if picked.next_hop == c256[0].next_hop {
            heavy_selected += 1;
        } else {
            light_selected += 1;
        }
    }
    assert!(
        (3600..=4600).contains(&heavy_selected) && light_selected > 3500,
        "256-way selection must split ~50/50 (heavy={heavy_selected}, light={light_selected})"
    );

    // 2. 512-way weighted route (255 + 511x1 = 766): preserves ~33.3% heavy share and
    //    nonzero uniform light shares via TVD-bounded selection (bucket or rendezvous).
    let mut w512 = vec![1u32; 512];
    w512[0] = 255;
    let c512 = make_candidates(&w512);
    let table512 = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c512);
    let mut heavy_512 = 0usize;
    let mut light_512 = 0usize;
    for h in 0..600u64 {
        let (picked, live) = crate::afxdp::forwarding::select_route_next_hop_with_buckets(
            &c512,
            Some(&table512),
            h.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            |nh| u64::from(u32::from(nh.next_hop.unwrap())),
            |nh| nh.weight,
            |_| true,
            |_| true,
        )
        .expect("512-way member selected");
        assert!(live);
        if picked.next_hop == c512[0].next_hop {
            heavy_512 += 1;
        } else {
            light_512 += 1;
        }
    }
    assert!(
        (150..=250).contains(&heavy_512) && light_512 > 350,
        "512-way 255:1x511 must give heavy ~33.3% (~200/600), got heavy={heavy_512}, light={light_512}"
    );

    // 3. Equal-weight 256-way control stays compact at 256 buckets (TVD = 0%).
    let c256_eq = make_candidates(&vec![1u32; 256]);
    let table256_eq = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c256_eq);
    assert_eq!(table256_eq.len(), 256);

    // 4. High-fanout TVD fallbacks: L-infinity would be vacuous on these shapes
    //    (e.g. 1000x255 + 3000x1 has 72% aggregate distortion yet L-infinity = 0.074%).
    //    All must return empty WcmpBucketTable so selection falls back to weighted rendezvous.
    let mut w_1000_3000 = vec![255u32; 1000];
    w_1000_3000.resize(4000, 1);
    let c_1000_3000 = make_candidates(&w_1000_3000);
    let t_1000_3000 = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c_1000_3000);
    assert!(
        t_1000_3000.is_empty(),
        "1000x255 + 3000x1 must trigger TVD fallback to weighted rendezvous"
    );

    let mut w_50_1998 = vec![255u32; 50];
    w_50_1998.resize(2048, 1);
    let c_50_1998 = make_candidates(&w_50_1998);
    let t_50_1998 = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c_50_1998);
    assert!(
        t_50_1998.is_empty(),
        "50x255 + 1998x1 must trigger TVD fallback to weighted rendezvous"
    );

    let c_1500_eq = make_candidates(&vec![1u32; 1500]);
    let t_1500_eq = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c_1500_eq);
    assert!(
        t_1500_eq.is_empty(),
        "1500x1 non-power-of-2 high-fanout must trigger TVD fallback (avoiding 2:1 skew)"
    );

    // 5. 4096-way 255:1x4095 also triggers TVD fallback and preserves heavy share via
    //    `select_route_next_hop_with_buckets(&c4096, Some(&table4096), ...)`.
    let mut w4096 = vec![1u32; 4096];
    w4096[0] = 255;
    let c4096 = make_candidates(&w4096);
    let table4096 = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c4096);
    assert!(
        table4096.is_empty(),
        "4096-way 255:1x4095 must bypass distorted bucket table for weighted rendezvous"
    );
    let mut heavy_rv = 0usize;
    for h in 0..500u64 {
        let (picked, live) = crate::afxdp::forwarding::select_route_next_hop_with_buckets(
            &c4096,
            Some(&table4096),
            h.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            |nh| u64::from(u32::from(nh.next_hop.unwrap())),
            |nh| nh.weight,
            |_| true,
            |_| true,
        )
        .expect("rendezvous fallback selects live member");
        assert!(live);
        if picked.next_hop == c4096[0].next_hop {
            heavy_rv += 1;
        }
    }
    assert!(
        heavy_rv >= 10,
        "weighted rendezvous fallback must preserve heavy share (~5.86% => ~29/500), got {heavy_rv}"
    );
}
