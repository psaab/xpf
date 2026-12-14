//! Regression tests for Wave 4 Lane 3 QinQ/GRE/WCMP defects (#19726–#19732).

use super::frame::qinq::{ETHERTYPE_8021AD, ETHERTYPE_8021Q, ETHERTYPE_QINQ_LEGACY};
use super::*;
use crate::{
    ConfigSnapshot, InterfaceAddressSnapshot, InterfaceSnapshot, NeighborSnapshot, RouteSnapshot,
    TunnelEndpointSnapshot, ZoneSnapshot,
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
}

#[test]
fn wcmp_256_and_512_member_weighted_routes_preserve_shares_19732() {
    let make_candidates = |n: usize, heavy_weight: u32| -> Vec<RouteNextHopV4> {
        (0..n)
            .map(|i| RouteNextHopV4 {
                ifindex: 10,
                tunnel_endpoint_id: 0,
                next_hop: Some(Ipv4Addr::new(
                    10,
                    ((i >> 16) & 0xff) as u8,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                )),
                weight: if i == 0 { heavy_weight } else { 1 },
                link_down: false,
                logical_interface_id: 0,
            })
            .collect()
    };

    // 1. 256-way weighted route: member 0 weight 255, members 1..255 weight 1 (total 510).
    //    Pre-fix: sized to 256 buckets and collapsed every member to 1/256 (0.39%).
    //    Post-fix: sized to 512 buckets; heavy member gets 256/512 (50.0%) and every
    //    lightweight member retains >= 1 bucket.
    let c256 = make_candidates(256, 255);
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

    // End-to-end selection distribution across 8,192 distinct flow hashes.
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

    // 2. 512-way weighted route (255 + 511x1 = 766) must grow to 1024 buckets (~33.3% heavy).
    let c512 = make_candidates(512, 255);
    let table512 = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c512);
    assert_eq!(table512.len(), 1024);
    let heavy_512 = table512.as_slice().iter().filter(|&&idx| idx == 0).count();
    assert!(
        (335..=347).contains(&heavy_512),
        "512-way heavy bucket count = {heavy_512}, want ~341/1024 (33.3%)"
    );

    // 3. Equal-weight 256-way control stays compact at 256 buckets (1 each).
    let c256_eq = make_candidates(256, 1);
    let table256_eq = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c256_eq);
    assert_eq!(table256_eq.len(), 256);

    // 4. Beyond WCMP_MAX_BUCKETS distortion guard: 4096-way 255:1x4095 returns an empty
    //    bucket table so selection falls back to weighted rendezvous rather than equalizing.
    let c4096 = make_candidates(4096, 255);
    let table4096 = crate::afxdp::forwarding::build_wcmp_buckets_v4(&c4096);
    assert!(
        table4096.is_empty(),
        "4096-way 255:1x4095 must bypass distorted bucket table for weighted rendezvous"
    );
    let mut heavy_rv = 0usize;
    for h in 0..500u64 {
        let (picked, live) = crate::afxdp::forwarding::select_route_next_hop_with_buckets(
            &c4096,
            None,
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
