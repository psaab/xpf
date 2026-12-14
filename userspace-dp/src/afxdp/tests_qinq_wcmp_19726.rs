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
