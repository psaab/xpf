// SYN-cookie SYN-ACK/RST builders, apply-NAT checksum/GRE/ESP handling, reverse-SNAT L3 extraction, and in-place VLAN/ICMP/NAT64 frame rewrites.
//
// Split out of afxdp/frame/tests.rs (#4840) as a sibling `#[path]` test
// module loaded from afxdp/frame/mod.rs. Pure code motion: every #[test]
// fn is moved verbatim; shared test-support helpers live in
// afxdp/frame/tests_support.rs.
#![allow(unused_imports)]

use super::super::test_fixtures::*;
use super::*;
use crate::event_stream::DataplaneEventRateLimitConfig;
use crate::event_stream::codec::DataplaneEventKind;
use crate::test_zone_ids::*;
use crate::{FirewallFilterSnapshot, FirewallTermSnapshot, ThreeColorPolicerSnapshot};
use super::tests_support::*;

#[test]
fn syn_cookie_syn_ack_builder_swaps_tuple_and_preserves_vlan() {
    let client = Ipv4Addr::new(192, 0, 2, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        80,
        0x0800,
    );
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, PROTO_TCP, 0x00, 0x00,
    ]);
    frame.extend_from_slice(&client.octets());
    frame.extend_from_slice(&server.octets());
    let ip_csum = checksum16(&frame[18..38]);
    frame[28..30].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&49152u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&0x0102_0304u32.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.extend_from_slice(&[0x50, TCP_FLAG_SYN, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00]);
    recompute_l4_checksum_ipv4(&mut frame[18..], 20, PROTO_TCP, false).expect("tcp sum");

    let out =
        build_syn_cookie_syn_ack_frame(&frame, 0xaabb_ccdd, 1460).expect("syn-cookie syn-ack");

    assert_eq!(&out[0..6], &[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(&out[6..12], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    assert_eq!(&out[12..18], &frame[12..18]);
    assert_eq!(&out[30..34], &server.octets());
    assert_eq!(&out[34..38], &client.octets());
    assert_eq!(u16::from_be_bytes([out[20], out[21]]), 44);
    assert_eq!(u16::from_be_bytes([out[38], out[39]]), 443);
    assert_eq!(u16::from_be_bytes([out[40], out[41]]), 49152);
    assert_eq!(
        u32::from_be_bytes([out[42], out[43], out[44], out[45]]),
        0xaabb_ccdd
    );
    assert_eq!(
        u32::from_be_bytes([out[46], out[47], out[48], out[49]]),
        0x0102_0305
    );
    assert_eq!(out[50] >> 4, 6);
    assert_eq!(out[51], TCP_FLAG_SYN | 0x10);
    assert_eq!(&out[58..62], &[2, 4, 0x05, 0xb4]);
    assert_eq!(checksum16(&out[18..38]), 0);
    assert!(tcp_checksum_ok_ipv4(&out[18..]));
}


#[test]
fn syn_cookie_ipv4_syn_ack_builder_pads_to_ethernet_minimum() {
    let client = Ipv4Addr::new(192, 0, 2, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let frame = build_ipv4_tcp_frame(client, server, 49152, 443, 0x0102_0304, 0, TCP_FLAG_SYN);

    let out =
        build_syn_cookie_syn_ack_frame(&frame, 0xaabb_ccdd, 1460).expect("syn-cookie syn-ack");

    assert_eq!(out.len(), 60);
    assert_eq!(u16::from_be_bytes([out[16], out[17]]), 44);
    assert_eq!(&out[54..58], &[2, 4, 0x05, 0xb4]);
    assert_eq!(&out[58..60], &[0, 0]);
    assert_eq!(checksum16(&out[14..34]), 0);
    assert!(tcp_checksum_ok_ipv4(&out[14..]));
}


#[test]
fn syn_cookie_ipv4_rst_builder_pads_to_ethernet_minimum() {
    let client = Ipv4Addr::new(192, 0, 2, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let frame = build_ipv4_tcp_frame(client, server, 49152, 443, 0x1111_2222, 0x3333_4444, 0x10);

    let out = build_syn_cookie_ack_rst_frame(&frame).expect("syn-cookie rst");

    assert_eq!(out.len(), 60);
    assert_eq!(u16::from_be_bytes([out[16], out[17]]), 40);
    assert_eq!(
        u32::from_be_bytes([out[38], out[39], out[40], out[41]]),
        0x3333_4444
    );
    assert_eq!(
        u32::from_be_bytes([out[42], out[43], out[44], out[45]]),
        0x1111_2223
    );
    assert_eq!(out[47], TCP_FLAG_RST | 0x10);
    assert_eq!(&out[48..50], &[0, 0]);
    assert_eq!(&out[54..60], &[0, 0, 0, 0, 0, 0]);
    assert_eq!(checksum16(&out[14..34]), 0);
    assert!(tcp_checksum_ok_ipv4(&out[14..]));
}


#[test]
fn syn_cookie_vlan_ipv4_rst_builder_pads_to_ethernet_minimum() {
    let client = Ipv4Addr::new(192, 0, 2, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        80,
        0x0800,
    );
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, PROTO_TCP, 0x00, 0x00,
    ]);
    frame.extend_from_slice(&client.octets());
    frame.extend_from_slice(&server.octets());
    let ip_csum = checksum16(&frame[18..38]);
    frame[28..30].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&49152u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&0x1111_2222u32.to_be_bytes());
    frame.extend_from_slice(&0x3333_4444u32.to_be_bytes());
    frame.extend_from_slice(&[0x50, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00]);
    recompute_l4_checksum_ipv4(&mut frame[18..], 20, PROTO_TCP, false).expect("tcp sum");

    let out = build_syn_cookie_ack_rst_frame(&frame).expect("syn-cookie rst");

    assert_eq!(out.len(), 60);
    assert_eq!(&out[12..18], &frame[12..18]);
    assert_eq!(u16::from_be_bytes([out[20], out[21]]), 40);
    assert_eq!(
        u32::from_be_bytes([out[42], out[43], out[44], out[45]]),
        0x3333_4444
    );
    assert_eq!(
        u32::from_be_bytes([out[46], out[47], out[48], out[49]]),
        0x1111_2223
    );
    assert_eq!(out[51], TCP_FLAG_RST | 0x10);
    assert_eq!(&out[52..54], &[0, 0]);
    assert_eq!(&out[58..60], &[0, 0]);
    assert_eq!(checksum16(&out[18..38]), 0);
    assert!(tcp_checksum_ok_ipv4(&out[18..]));
}


#[test]
fn syn_cookie_ack_rst_builder_uses_received_ack_as_rst_seq() {
    let client = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10);
    let server = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 20);
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        0,
        0x86dd,
    );
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&20u16.to_be_bytes());
    frame.push(PROTO_TCP);
    frame.push(64);
    frame.extend_from_slice(&client.octets());
    frame.extend_from_slice(&server.octets());
    frame.extend_from_slice(&49152u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&0x1111_2222u32.to_be_bytes());
    frame.extend_from_slice(&0x3333_4444u32.to_be_bytes());
    frame.extend_from_slice(&[0x50, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00]);
    recompute_l4_checksum_ipv6(&mut frame[14..], 40, PROTO_TCP).expect("tcp sum");

    let out = build_syn_cookie_ack_rst_frame(&frame).expect("syn-cookie rst");

    assert_eq!(&out[0..6], &[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    assert_eq!(&out[6..12], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    assert_eq!(&out[22..38], &server.octets());
    assert_eq!(&out[38..54], &client.octets());
    assert_eq!(u16::from_be_bytes([out[18], out[19]]), 20);
    assert_eq!(u16::from_be_bytes([out[54], out[55]]), 443);
    assert_eq!(u16::from_be_bytes([out[56], out[57]]), 49152);
    assert_eq!(
        u32::from_be_bytes([out[58], out[59], out[60], out[61]]),
        0x3333_4444
    );
    assert_eq!(
        u32::from_be_bytes([out[62], out[63], out[64], out[65]]),
        0x1111_2223
    );
    assert_eq!(out[67], TCP_FLAG_RST | 0x10);
    assert_eq!(&out[68..70], &[0, 0]);
    assert!(tcp_checksum_ok_ipv6(&out[14..]));
}


#[test]
fn apply_nat_ipv4_recomputes_tcp_checksum() {
    let mut packet = vec![
        0x45, 0x00, 0x00, 0x30, 0x00, 0x01, 0x00, 0x00, 64, PROTO_TCP, 0x00, 0x00, 10, 0, 61, 102,
        172, 16, 80, 200, 0x9c, 0x40, 0x14, 0x51, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x50, 0x18, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, b't', b'e', b's', b't', b'd', b'a', b't',
        b'a',
    ];
    let ip_sum = checksum16(&packet[..20]);
    packet[10] = (ip_sum >> 8) as u8;
    packet[11] = ip_sum as u8;
    recompute_l4_checksum_ipv4(&mut packet, 20, PROTO_TCP, false).expect("initial tcp sum");
    assert!(tcp_checksum_ok_ipv4(&packet));

    apply_nat_ipv4(
        &mut packet,
        PROTO_TCP,
        NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            rewrite_dst: None,
            ..NatDecision::default()
        },
        false,
    )
    .expect("apply nat");

    assert_eq!(&packet[12..16], &[172, 16, 80, 8]);
    assert!(tcp_checksum_ok_ipv4(&packet));
}


// #3111 FAIL-ON-REVERT: the generic NAT rewriter must NOT write an L4
// "port" for a port-less protocol. apply_nat_ipv4 is fed a NatDecision
// that (as a buggy pool allocator would) carries rewrite_src_port =
// Some(_) for a GRE packet. The TCP|UDP gate in apply_nat_port_rewrite
// must suppress the port write so the first two bytes of the GRE header
// (flags/version) survive; only the source IP is translated. Reverting
// that gate writes 0xBEEF over the GRE flags -> RED.
#[test]
fn apply_nat_ipv4_gre_preserves_l4_header() {
    let mut packet = vec![
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 64, crate::ip_proto::PROTO_GRE, 0x00, 0x00,
        10, 0, 1, 100, 8, 8, 8, 8,
        // GRE header: flags/version, protocol-type, then key.
        0x30, 0x01, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef,
    ];
    let ip_sum = checksum16(&packet[..20]);
    packet[10] = (ip_sum >> 8) as u8;
    packet[11] = ip_sum as u8;

    apply_nat_ipv4(
        &mut packet,
        crate::ip_proto::PROTO_GRE,
        NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            rewrite_src_port: Some(0xBEEF),
            ..NatDecision::default()
        },
        false,
    )
    .expect("apply nat");

    // Source IP translated, destination untouched.
    assert_eq!(&packet[12..16], &[203, 0, 113, 1]);
    assert_eq!(&packet[16..20], &[8, 8, 8, 8]);
    // GRE flags/version (first 2 L4 bytes) PRESERVED.
    assert_eq!(
        &packet[20..22],
        &[0x30, 0x01],
        "GRE header must not be overwritten by a NAT port"
    );
}


// #3111 FAIL-ON-REVERT: same gate, ESP (proto 50). A port write at the L4
// offset would land on the ESP SPI high half. The whole SPI must survive;
// only the source IP is translated.
#[test]
fn apply_nat_ipv4_esp_preserves_spi() {
    let mut packet = vec![
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 64, crate::ip_proto::PROTO_ESP, 0x00, 0x00,
        10, 0, 1, 100, 8, 8, 8, 8,
        // ESP header: SPI (4B) + sequence (4B).
        0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x00, 0x01,
    ];
    let ip_sum = checksum16(&packet[..20]);
    packet[10] = (ip_sum >> 8) as u8;
    packet[11] = ip_sum as u8;

    apply_nat_ipv4(
        &mut packet,
        crate::ip_proto::PROTO_ESP,
        NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            rewrite_src_port: Some(0xBEEF),
            ..NatDecision::default()
        },
        false,
    )
    .expect("apply nat");

    assert_eq!(&packet[12..16], &[203, 0, 113, 1]);
    assert_eq!(
        &packet[20..24],
        &[0xAA, 0xBB, 0xCC, 0xDD],
        "ESP SPI must not be overwritten by a NAT port"
    );
}


#[test]
fn extract_l3_packet_with_nat_rewrites_reverse_snat_reply_v4() {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        [0x02, 0xbf, 0x72, 0x00, 0x50, 0x08],
        80,
        0x0800,
    );
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x30, 0x00, 0x01, 0x00, 0x00, 63, PROTO_TCP, 0x00, 0x00, 172, 16, 80,
        200, 172, 16, 80, 8, 0x14, 0x51, 0x9c, 0x40, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x50, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, b't', b'e', b's', b't', b'd', b'a',
        b't', b'a',
    ]);
    let ip_sum = checksum16(&frame[18..38]);
    frame[28] = (ip_sum >> 8) as u8;
    frame[29] = ip_sum as u8;
    recompute_l4_checksum_ipv4(&mut frame[18..], 20, PROTO_TCP, false).expect("tcp sum");

    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 18,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        ..UserspaceDpMeta::default()
    };
    let packet = extract_l3_packet_with_nat(
        &frame,
        meta,
        NatDecision {
            rewrite_src: None,
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))),
            ..NatDecision::default()
        },
    )
    .expect("slow-path packet");
    assert_eq!(&packet[12..16], &[172, 16, 80, 200]);
    assert_eq!(&packet[16..20], &[10, 0, 61, 102]);
    assert!(tcp_checksum_ok_ipv4(&packet));
}


#[test]
fn extract_l3_packet_with_nat_rewrites_reverse_snat_reply_v6() {
    let src_ip = "2001:559:8585:80::200".parse::<Ipv6Addr>().unwrap();
    let dst_ip = "2001:559:8585:80::8".parse::<Ipv6Addr>().unwrap();
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08],
        80,
        0x86dd,
    );
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00, 0x00, 0x20, PROTO_TCP, 63]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    frame.extend_from_slice(&[
        0x14, 0x51, 0x95, 0x2c, 0x31, 0x96, 0xc8, 0x32, 0x08, 0xf0, 0x5a, 0xc6, 0x50, 0x10, 0x00,
        0x40, 0x00, 0x00, 0x00, 0x00, b't', b'e', b's', b't', b'd', b'a', b't', b'a', b't', b'e',
        b's', b't',
    ]);
    recompute_l4_checksum_ipv6(&mut frame[18..], 40, PROTO_TCP).expect("tcp sum");

    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 18,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        ..UserspaceDpMeta::default()
    };
    let packet = extract_l3_packet_with_nat(
        &frame,
        meta,
        NatDecision {
            rewrite_src: None,
            rewrite_dst: Some(IpAddr::V6("2001:559:8585:ef00::102".parse().unwrap())),
            ..NatDecision::default()
        },
    )
    .expect("slow-path packet");
    assert_eq!(
        Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap()),
        src_ip
    );
    assert_eq!(
        Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()),
        "2001:559:8585:ef00::102".parse::<Ipv6Addr>().unwrap()
    );
    assert!(tcp_checksum_ok_ipv6(&packet));
}


#[test]
fn build_forwarded_frame_keeps_tcp_checksum_valid_after_snat() {
    let state = build_forwarding_state(&nat_snapshot());
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x0800,
    );
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x30, 0x00, 0x01, 0x00, 0x00, 64, PROTO_TCP, 0x00, 0x00, 10, 0, 61, 102,
        172, 16, 80, 200, 0x9c, 0x40, 0x14, 0x51, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x50, 0x18, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, b't', b'e', b's', b't', b'd', b'a', b't',
        b'a',
    ]);
    let ip_sum = checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = ip_sum as u8;
    recompute_l4_checksum_ipv4(&mut frame[14..], 20, PROTO_TCP, false).expect("tcp sum");

    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        ..UserspaceDpMeta::default()
    };
    let out = build_forwarded_frame(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &SessionDecision { resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 11,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))),
            neighbor_mac: Some([0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
            tx_vlan_id: 80,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        }, nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            rewrite_dst: None,
            ..NatDecision::default()
        }, install_table_domain: 0, install_table_check: 0 },
        &state,
        None,
    )
    .expect("forwarded frame");

    assert_eq!(&out[30..34], &[172, 16, 80, 8]);
    assert_eq!(out[26], 63);
    assert!(tcp_checksum_ok_ipv4(&out[18..]));
}


#[test]
fn rewrite_forwarded_frame_in_place_keeps_icmpv6_checksum_valid_after_snat() {
    let src_ip = "2001:559:8585:ef00::100".parse::<Ipv6Addr>().unwrap();
    let dst_ip = "2001:559:8585:80::200".parse::<Ipv6Addr>().unwrap();

    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x86dd,
    );
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00, 0x00, 0x08, PROTO_ICMPV6, 64]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    frame.extend_from_slice(&[128, 0, 0, 0, 0x12, 0x34, 0x00, 0x01]);
    let sum = checksum16_ipv6(src_ip, dst_ip, PROTO_ICMPV6, &frame[54..]);
    frame[56] = (sum >> 8) as u8;
    frame[57] = sum as u8;

    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision { resolution: ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 12,
        tx_ifindex: 11,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V6(dst_ip)),
        neighbor_mac: Some([0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]),
        src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
        tx_vlan_id: 80,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }, nat: NatDecision {
        rewrite_src: Some(IpAddr::V6("2001:559:8585:80::8".parse().unwrap())),
        ..NatDecision::default()
    }, install_table_domain: 0, install_table_check: 0 };
    let rewrite_result = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &decision,
        false,
        None,
        0,
    )
    .expect("in-place v6 forward");
    let out = area
        .slice(rewrite_result.offset as usize, rewrite_result.len as usize)
        .expect("rewritten frame");
    assert_eq!(&out[0..6], &[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
    assert_eq!(&out[6..12], &[0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]);
    assert_eq!(out[25], 63);
    assert_eq!(
        Ipv6Addr::from(<[u8; 16]>::try_from(&out[26..42]).unwrap()),
        "2001:559:8585:80::8".parse::<Ipv6Addr>().unwrap()
    );
    assert!(icmpv6_checksum_ok(&out[18..]));
}


#[test]
fn rewrite_forwarded_frame_in_place_pushes_vlan_by_shifting_tx_descriptor() {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 1, 1),
        Ipv4Addr::new(172, 16, 80, 200),
        64,
    );
    let rx_addr = 256usize;
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(rx_addr, frame.len())
        .unwrap()
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };

    let rewrite_result = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: rx_addr as u64,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &l2_rewrite_test_decision(80),
        false,
        None,
        0,
    )
    .expect("vlan push");

    assert_eq!(rewrite_result.offset, (rx_addr - 4) as u64);
    assert_eq!(rewrite_result.len, frame.len() as u32 + 4);
    assert_eq!(
        rewrite_result.l2_rewrite,
        InPlaceL2Rewrite::VlanPushDescriptor
    );
    let out = area
        .slice(rewrite_result.offset as usize, rewrite_result.len as usize)
        .expect("out");
    assert_eq!(&out[0..6], &[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
    assert_eq!(&out[6..12], &[0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]);
    assert_eq!(u16::from_be_bytes([out[12], out[13]]), 0x8100);
    assert_eq!(u16::from_be_bytes([out[14], out[15]]) & 0x0fff, 80);
    assert_eq!(u16::from_be_bytes([out[16], out[17]]), 0x0800);
    assert_eq!(out[18], 0x45);
    assert_eq!(
        area.slice(rx_addr + 14, 1).expect("ip-at-original-address")[0],
        0x45
    );
}


#[test]
fn rewrite_forwarded_frame_in_place_pops_vlan_by_shifting_tx_descriptor() {
    let frame = build_icmp_echo_frame_v4_vlan(
        Ipv4Addr::new(10, 0, 1, 1),
        Ipv4Addr::new(172, 16, 80, 200),
        64,
        80,
    );
    let rx_addr = 256usize;
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(rx_addr, frame.len())
        .unwrap()
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 18,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };

    let rewrite_result = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: rx_addr as u64,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &l2_rewrite_test_decision(0),
        false,
        None,
        0,
    )
    .expect("vlan pop");

    assert_eq!(rewrite_result.offset, (rx_addr + 4) as u64);
    assert_eq!(rewrite_result.len, frame.len() as u32 - 4);
    assert_eq!(
        rewrite_result.l2_rewrite,
        InPlaceL2Rewrite::VlanPopDescriptor
    );
    let out = area
        .slice(rewrite_result.offset as usize, rewrite_result.len as usize)
        .expect("out");
    assert_eq!(&out[0..6], &[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
    assert_eq!(&out[6..12], &[0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]);
    assert_eq!(u16::from_be_bytes([out[12], out[13]]), 0x0800);
    assert_eq!(out[14], 0x45);
    assert_eq!(
        area.slice(rx_addr + 18, 1).expect("ip-at-original-address")[0],
        0x45
    );
}


#[test]
fn rewrite_forwarded_frame_in_place_pushes_vlan_with_memmove_without_headroom() {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 1, 1),
        Ipv4Addr::new(172, 16, 80, 200),
        64,
    );
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .unwrap()
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };

    let rewrite_result = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &l2_rewrite_test_decision(80),
        false,
        None,
        0,
    )
    .expect("vlan push fallback");

    assert_eq!(rewrite_result.offset, 0);
    assert_eq!(
        rewrite_result.l2_rewrite,
        InPlaceL2Rewrite::VlanPushMemmoveNoHeadroom
    );
    let out = area
        .slice(rewrite_result.offset as usize, rewrite_result.len as usize)
        .expect("out");
    assert_eq!(u16::from_be_bytes([out[12], out[13]]), 0x8100);
    assert_eq!(u16::from_be_bytes([out[16], out[17]]), 0x0800);
    assert_eq!(out[18], 0x45);
}


#[test]
fn rewrite_forwarded_frame_in_place_keeps_icmpv6_echo_identifier_and_sequence() {
    let src_ip = "2001:559:8585:ef00::100".parse::<Ipv6Addr>().unwrap();
    let dst_ip = "2607:f8b0:4005:814::200e".parse::<Ipv6Addr>().unwrap();
    let echo_id = 0x3e0f;
    let echo_seq = 0x80e9;

    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x86dd,
    );
    frame.extend_from_slice(&[0x60, 0x07, 0x9f, 0x9c, 0x00, 0x18, PROTO_ICMPV6, 2]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    frame.extend_from_slice(&[
        128,
        0,
        0,
        0,
        (echo_id >> 8) as u8,
        echo_id as u8,
        (echo_seq >> 8) as u8,
        echo_seq as u8,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    let sum = checksum16_ipv6(src_ip, dst_ip, PROTO_ICMPV6, &frame[54..]);
    frame[56] = (sum >> 8) as u8;
    frame[57] = sum as u8;

    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        flow_src_port: echo_id,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision { resolution: ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 12,
        tx_ifindex: 11,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V6(dst_ip)),
        neighbor_mac: Some([0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]),
        src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
        tx_vlan_id: 80,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }, nat: NatDecision {
        rewrite_src: Some(IpAddr::V6("2001:559:8585:50::8".parse().unwrap())),
        ..NatDecision::default()
    }, install_table_domain: 0, install_table_check: 0 };

    let rewrite_result = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &decision,
        false,
        None,
        0,
    )
    .expect("in-place v6 echo forward");
    let out = area
        .slice(rewrite_result.offset as usize, rewrite_result.len as usize)
        .expect("rewritten frame");

    let packet = &out[18..];
    assert_eq!(packet[40], 128);
    assert_eq!(packet[41], 0);
    assert_eq!(u16::from_be_bytes([packet[44], packet[45]]), echo_id);
    assert_eq!(u16::from_be_bytes([packet[46], packet[47]]), echo_seq);
    assert!(icmpv6_checksum_ok(packet));
}


// #4074 FAIL-ON-REVERT (RFC 5508 §3.1): pool SNAT translates the ICMP Query
// Identifier on the wire and repairs the ICMP checksum — forward (orig ->
// translated) on egress and reverse (translated -> orig) on the reply.
// Reverting `apply_nat_icmp_identifier_rewrite` leaves the identifier AND the
// checksum untouched, turning the translated-id and checksum assertions RED.
#[test]
fn rewrite_forwarded_frame_in_place_translates_icmpv4_echo_identifier() {
    let host = Ipv4Addr::new(10, 0, 1, 100);
    let target = Ipv4Addr::new(8, 8, 8, 8);
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let orig_id: u16 = 0x1234;
    let translated_id: u16 = 40001;
    // `flow_src_port` carries the packet's on-wire ICMP identifier (the parser
    // fills it); `restore_l4_tuple_from_meta` uses it, so it must match the
    // frame — orig id on the request, translated id on the reply.
    let meta_for = |flow_src_port: u16| UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        flow_src_port,
        ..UserspaceDpMeta::default()
    };
    let meta = meta_for(orig_id);

    // Forward: host -> target, echo request. SNAT src to pool + translate id.
    let frame = build_icmp_frame_v4(host, target, 64, 8, orig_id);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .unwrap()
        .copy_from_slice(&frame);
    let fwd_nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(pool)),
        rewrite_src_port: Some(translated_id),
        ..NatDecision::default()
    };
    let res = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &icmp_test_decision(fwd_nat),
        false,
        None,
        0,
    )
    .expect("fwd rewrite");
    let out = area
        .slice(res.offset as usize, res.len as usize)
        .expect("fwd out");
    // eth 14 + ip 20 => icmp at 34; type@34, identifier@38..40.
    assert_eq!(out[34], 8, "still an echo request");
    assert_eq!(&out[26..30], &pool.octets(), "src translated to pool");
    assert_eq!(
        u16::from_be_bytes([out[38], out[39]]),
        translated_id,
        "identifier translated on the wire",
    );
    assert_eq!(
        checksum16(&out[34..]),
        0,
        "ICMPv4 checksum valid after id rewrite",
    );

    // Reverse: reply target -> pool carries the translated id; un-NAT restores
    // the original id and dst. Use the real NatDecision::reverse inversion.
    let reply = build_icmp_frame_v4(target, pool, 64, 0, translated_id);
    let mut rarea = MmapArea::new(4096).expect("mmap");
    rarea
        .slice_mut(0, reply.len())
        .unwrap()
        .copy_from_slice(&reply);
    let rev_nat = fwd_nat.reverse(IpAddr::V4(host), IpAddr::V4(target), orig_id, 0);
    let rres = rewrite_forwarded_frame_in_place(
        &rarea,
        XdpDesc {
            addr: 0,
            len: reply.len() as u32,
            options: 0,
        },
        meta_for(translated_id),
        &icmp_test_decision(rev_nat),
        false,
        None,
        0,
    )
    .expect("rev rewrite");
    let rout = rarea
        .slice(rres.offset as usize, rres.len as usize)
        .expect("rev out");
    assert_eq!(rout[34], 0, "still an echo reply");
    assert_eq!(&rout[30..34], &host.octets(), "dst un-NAT'd to the host");
    assert_eq!(
        u16::from_be_bytes([rout[38], rout[39]]),
        orig_id,
        "identifier restored to the original on the reply",
    );
    assert_eq!(
        checksum16(&rout[34..]),
        0,
        "ICMPv4 checksum valid after reverse id rewrite",
    );
}


#[test]
fn nat64_4381_forward_frame_translates_l4_source_port() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap(); // ::8.8.8.8
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let orig_sport = 5000u16;
    let translated = 40001u16;

    let frame = build_ipv6_tcp_syn_with_mss(client, synthetic, orig_sport, 443, 1460);
    let decision = icmp_test_decision(Nat64State::forward_decision(pool, server, translated));
    let out = build_nat64_forwarded_frame(&frame, nat64_forward_meta(), &decision, None, false, &ForwardingState::default(), None)
        .expect("forward NAT64 frame");

    // Output is IPv4 (eth 14 + ip 20 => L4 at 34); src IP @26..30, TCP src
    // port @34..36, dst port @36..38.
    assert_eq!(&out[26..30], &pool.octets(), "src IP translated to pool");
    assert_eq!(&out[30..34], &server.octets(), "dst IP is the real server");
    assert_eq!(
        u16::from_be_bytes([out[34], out[35]]),
        translated,
        "#4381: L4 source port rewritten to the unique translated port"
    );
    assert_eq!(
        u16::from_be_bytes([out[36], out[37]]),
        443,
        "destination port unchanged"
    );
    // The TCP checksum after the incremental port+address delta equals a full
    // recompute (one's-complement exactness).
    let mut recomputed = out.clone();
    recompute_l4_checksum_ipv4(&mut recomputed[14..], 20, PROTO_TCP, false).expect("v4 sum");
    assert_eq!(
        &out[50..52],
        &recomputed[50..52],
        "TCP checksum valid after forward port translation"
    );
}


#[test]
fn nat64_2562_forward_nonfirst_fragment_frame_translates_l3_only() {
    // #2562: build_nat64_forwarded_frame must L3-translate a NON-first v6
    // fragment (no L4 header) using the association-carried decision, instead of
    // dropping it. Frame = eth(14) + v6(40) + Fragment Header(8) + payload.
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap(); // ::8.8.8.8
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let ident: u32 = 0x0001_2345;
    let payload: &[u8] = &[0x5Au8; 24];

    let mut frame = vec![0u8; 14 + 40 + 8 + payload.len()];
    // Ethernet: dst/src MAC arbitrary, ethertype IPv6.
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    // IPv6 header.
    frame[14] = 0x60;
    let v6_payload_len = (8 + payload.len()) as u16;
    frame[18..20].copy_from_slice(&v6_payload_len.to_be_bytes());
    frame[20] = 44; // next header = Fragment
    frame[21] = 64; // hop limit
    frame[22..38].copy_from_slice(&client.octets());
    frame[38..54].copy_from_slice(&synthetic.octets());
    // Fragment Header (offset 100 units => non-first, MF=0).
    frame[54] = PROTO_UDP; // next header
    let word: u16 = (100u16 << 3) | 0;
    frame[56..58].copy_from_slice(&word.to_be_bytes());
    frame[58..62].copy_from_slice(&ident.to_be_bytes());
    frame[62..].copy_from_slice(payload);

    let decision = icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
    let out = build_nat64_forwarded_frame(&frame, nat64_forward_meta(), &decision, None, false, &ForwardingState::default(), None)
        .expect("#2562: non-first v6 fragment L3-translates, not dropped");

    // Output is eth(14) + IPv4(20) + payload; NO L4 rewrite.
    assert_eq!(out[14] >> 4, 4, "output is IPv4");
    assert_eq!(&out[26..30], &pool.octets(), "inherited SNAT source");
    assert_eq!(&out[30..34], &server.octets(), "inherited v4 destination");
    // v4 ident = low 16 of the v6 ident; offset preserved; MF=0; DF=0.
    assert_eq!(
        u16::from_be_bytes([out[18], out[19]]),
        (ident & 0xFFFF) as u16
    );
    let fw = u16::from_be_bytes([out[20], out[21]]);
    assert_eq!(fw & 0x1FFF, 100, "fragment offset preserved");
    assert_eq!(fw & 0x2000, 0, "MF=0 (last fragment)");
    assert_eq!(fw & 0x4000, 0, "DF cleared");
    // Payload copied verbatim.
    assert_eq!(&out[34..], payload, "payload verbatim, no L4 touch");
}


#[test]
fn nat64_4381_reverse_frame_restores_each_clients_original_port() {
    // Two clients behind ONE pool address, distinct translated ports; each
    // reply must restore its OWN original client port (no cross-talk).
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let cases: [(Ipv6Addr, u16, u16); 2] = [
        ("2001:db8::1".parse().unwrap(), 5000, 40001),
        ("2001:db8::2".parse().unwrap(), 5000, 40002),
    ];
    for (client, orig_sport, translated) in cases {
        // Reply: server:443 -> pool:translated (what the server replied to).
        let reply = build_ipv4_tcp_frame(
            server,
            pool,
            443,
            translated,
            1,
            1,
            crate::tcp_flags::TCP_ACK,
        );
        // Reverse decision = forward decision inverted (as poll_descriptor does).
        let fwd = Nat64State::forward_decision(pool, server, translated);
        let rev = fwd.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), orig_sport, 443);
        let decision = icmp_test_decision(rev);
        let info = Nat64ReverseInfo {
            orig_src_v6: client,
            orig_dst_v6: synthetic,
        };
        let out = build_nat64_forwarded_frame(
            &reply,
            nat64_reverse_meta(),
            &decision,
            Some(&info),
            false,
            &ForwardingState::default(), None)
        .expect("reverse NAT64 frame");

        // Output is IPv6 (eth 14 + ip 40 => L4 at 54); dst IP @38..54, TCP
        // src port @54..56, dst port @56..58.
        assert_eq!(
            &out[38..54],
            &client.octets(),
            "reply delivered to the correct original client"
        );
        assert_eq!(
            u16::from_be_bytes([out[54], out[55]]),
            443,
            "source (server) port unchanged"
        );
        assert_eq!(
            u16::from_be_bytes([out[56], out[57]]),
            orig_sport,
            "#4381: reply dst port restored to THIS client's original source port"
        );
        // Checksum valid after the reverse (dst-port + address) delta.
        let mut recomputed = out.clone();
        recompute_l4_checksum_ipv6(&mut recomputed[14..], 40, PROTO_TCP).expect("v6 sum");
        assert_eq!(
            &out[70..72],
            &recomputed[70..72],
            "TCP checksum valid after reverse port restoration"
        );
    }
}

// #5606: the NAT64 reverse (v4->v6) frame builder HARD-REQUIRES the request's
// `nat64_reverse` (original v6 src/dst) to translate a server's IPv4 reply back
// to IPv6. When the poll loop failed to thread it (the pre-#5606 hard-coded
// `nat64_reverse: None` on the live forward request), this AF_INET branch
// returned `None` and the reply was dropped. This pins BOTH halves of that
// contract: `Some(info)` yields a correct IPv6 reply addressed to the original
// client (NOT IPv4), and `None` fails closed (drops).
#[test]
fn nat64_5606_reverse_frame_requires_reverse_info_or_drops() {
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let translated = 40001u16;
    let orig_sport = 5000u16;

    // Reply: server:443 -> pool:translated (what the server replied to).
    let reply = build_ipv4_tcp_frame(
        server,
        pool,
        443,
        translated,
        1,
        1,
        crate::tcp_flags::TCP_ACK,
    );
    // Reverse decision = forward decision inverted (as poll_descriptor does).
    let fwd = Nat64State::forward_decision(pool, server, translated);
    let rev = fwd.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), orig_sport, 443);
    let decision = icmp_test_decision(rev);
    let info = Nat64ReverseInfo {
        orig_src_v6: client,
        orig_dst_v6: synthetic,
    };

    // WITH reverse info: a correct IPv6 reply addressed to the original client.
    // Output is IPv6 (eth 14 + ip 40): ethertype @12..14, src IP @22..38,
    // dst IP @38..54.
    let out = build_nat64_forwarded_frame(&reply, nat64_reverse_meta(), &decision, Some(&info), false, &ForwardingState::default(), None)
        .expect("#5606: reverse info present -> IPv6 reply built");
    assert_eq!(
        u16::from_be_bytes([out[12], out[13]]),
        0x86dd,
        "#5606: reverse reply must be IPv6 (ethertype 0x86dd), not IPv4"
    );
    assert_eq!(
        &out[22..38],
        &synthetic.octets(),
        "#5606: src = original v6 server (NAT64-prefix embedded), not the v4 pool"
    );
    assert_eq!(
        &out[38..54],
        &client.octets(),
        "#5606: dst = original v6 client, so the reply reaches the real host"
    );

    // WITHOUT reverse info: the builder cannot reconstruct the v6 tuple and
    // fails closed (None) — the pre-#5606 dropped-reply symptom.
    assert!(
        build_nat64_forwarded_frame(&reply, nat64_reverse_meta(), &decision, None, false, &ForwardingState::default(), None).is_none(),
        "#5606: missing reverse info must fail closed (None) — the dropped-reply symptom"
    );
}

#[test]
fn rewrite_forwarded_frame_in_place_translates_icmpv6_echo_identifier() {
    let host = "2001:559:8585:ef00::100".parse::<Ipv6Addr>().unwrap();
    let target = "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap();
    let pool = "2001:559:8585:80::8".parse::<Ipv6Addr>().unwrap();
    let orig_id: u16 = 0x3e0f;
    let translated_id: u16 = 40002;
    // `flow_src_port` mirrors the packet's on-wire ICMPv6 identifier so
    // `restore_l4_tuple_from_meta` is a no-op and MY incremental checksum
    // adjustment (not a full recompute) is what the test validates.
    let meta_for = |flow_src_port: u16| UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        flow_src_port,
        ..UserspaceDpMeta::default()
    };
    let meta = meta_for(orig_id);

    // Forward: host -> target, echo request (128). SNAT src + translate id.
    let frame = build_icmpv6_echo_frame(host, target, 64, 128, orig_id);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .unwrap()
        .copy_from_slice(&frame);
    let fwd_nat = NatDecision {
        rewrite_src: Some(IpAddr::V6(pool)),
        rewrite_src_port: Some(translated_id),
        ..NatDecision::default()
    };
    let res = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &icmp_test_decision(fwd_nat),
        false,
        None,
        0,
    )
    .expect("fwd v6 rewrite");
    let out = area
        .slice(res.offset as usize, res.len as usize)
        .expect("fwd v6 out");
    // eth 14 + ipv6 40 => icmp at 54; type@54, identifier@58..60.
    assert_eq!(out[54], 128, "still an echo request");
    assert_eq!(&out[22..38], &pool.octets(), "src translated to pool");
    assert_eq!(
        u16::from_be_bytes([out[58], out[59]]),
        translated_id,
        "identifier translated on the wire",
    );
    assert!(
        icmpv6_checksum_ok(&out[14..]),
        "ICMPv6 checksum valid after id rewrite",
    );

    // Reverse: reply target -> pool with the translated id; un-NAT restores it.
    let reply = build_icmpv6_echo_frame(target, pool, 64, 129, translated_id);
    let mut rarea = MmapArea::new(4096).expect("mmap");
    rarea
        .slice_mut(0, reply.len())
        .unwrap()
        .copy_from_slice(&reply);
    let rev_nat = fwd_nat.reverse(IpAddr::V6(host), IpAddr::V6(target), orig_id, 0);
    let rres = rewrite_forwarded_frame_in_place(
        &rarea,
        XdpDesc {
            addr: 0,
            len: reply.len() as u32,
            options: 0,
        },
        meta_for(translated_id),
        &icmp_test_decision(rev_nat),
        false,
        None,
        0,
    )
    .expect("rev v6 rewrite");
    let rout = rarea
        .slice(rres.offset as usize, rres.len as usize)
        .expect("rev v6 out");
    assert_eq!(rout[54], 129, "still an echo reply");
    assert_eq!(&rout[38..54], &host.octets(), "dst un-NAT'd to the host");
    assert_eq!(
        u16::from_be_bytes([rout[58], rout[59]]),
        orig_id,
        "identifier restored to the original on the reply",
    );
    assert!(
        icmpv6_checksum_ok(&rout[14..]),
        "ICMPv6 checksum valid after reverse id rewrite",
    );
}


// #4074: end-to-end — a DNAT'd ICMP echo (address-only, `rewrite_dst` set,
// `rewrite_dst_port` None, which is what the gated DNAT lookup now produces for
// a port-less protocol) must PRESERVE the ICMP Query Identifier and leave the
// checksum valid. This is the wire-level counterpart to the decision-layer test
// `dnat_pooled_port_does_not_translate_icmp_identifier`: the gate keeps
// `rewrite_dst_port` None, so `apply_nat_icmp_identifier_rewrite` no-ops here.
#[test]
fn rewrite_forwarded_frame_in_place_dnat_preserves_icmpv4_identifier() {
    let client = Ipv4Addr::new(198, 51, 100, 1);
    let public = Ipv4Addr::new(203, 0, 113, 10);
    let internal = Ipv4Addr::new(10, 0, 0, 5);
    let orig_id: u16 = 0x1234;
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        flow_src_port: orig_id,
        ..UserspaceDpMeta::default()
    };
    let frame = build_icmp_frame_v4(client, public, 64, 8, orig_id);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .unwrap()
        .copy_from_slice(&frame);
    // Address-only DNAT decision (the gated lookup's output for ICMP).
    let dnat = NatDecision {
        rewrite_dst: Some(IpAddr::V4(internal)),
        rewrite_dst_port: None,
        ..NatDecision::default()
    };
    let res = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &icmp_test_decision(dnat),
        false,
        None,
        0,
    )
    .expect("dnat rewrite");
    let out = area
        .slice(res.offset as usize, res.len as usize)
        .expect("dnat out");
    assert_eq!(&out[30..34], &internal.octets(), "dst translated by DNAT");
    assert_eq!(
        u16::from_be_bytes([out[38], out[39]]),
        orig_id,
        "ICMP identifier PRESERVED through address-only DNAT",
    );
    assert_eq!(
        checksum16(&out[34..]),
        0,
        "ICMPv4 checksum valid (identifier untouched)",
    );
}



// #5191 FAIL-ON-REVERT (RFC 792 / RFC 1624): the metadata ICMP-identifier
// restore in `restore_l4_tuple_from_meta` must repair the ICMPv4 checksum for
// the bytes it changes. IPv4 ICMP has no arm in `recompute_l4_checksum_ipv4`
// (only TCP and UDP), so before #5191 the restore rewrote [l4+4, l4+6) and the
// message left the box with the PRE-change checksum — every receiver
// (RFC 1122 §3.2.2 requires the check) discards it.
//
// The expected checksum here is computed INDEPENDENTLY, from the bytes the
// message must end up carrying, with the general `checksum16` routine — not
// read back from whatever the incremental adjuster produced. Reverting the
// `checksum16_adjust` write in `write_icmp_identifier` fails BOTH the
// independent-value assertion and the `checksum16(icmp) == 0` validity
// assertion.
#[test]
fn restore_icmpv4_identifier_repairs_the_icmp_checksum_5191() {
    let host = Ipv4Addr::new(10, 0, 1, 100);
    let target = Ipv4Addr::new(8, 8, 8, 8);
    let on_wire_id: u16 = 0x1111;
    let session_id: u16 = 0x2222;

    // The frame carries `on_wire_id`; the session metadata says the flow's
    // identifier is `session_id`, so the restore has a real repair to make.
    let frame = build_icmp_frame_v4(host, target, 64, 8, on_wire_id);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .unwrap()
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        flow_src_port: session_id,
        ..UserspaceDpMeta::default()
    };
    let res = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &icmp_test_decision(NatDecision::default()),
        false,
        None,
        0,
    )
    .expect("in-place icmpv4 forward");
    let out = area
        .slice(res.offset as usize, res.len as usize)
        .expect("rewritten frame");

    // eth 14 + ip 20 => ICMP at 34; type@34, checksum@36..38, ident@38..40.
    assert_eq!(out[34], 8, "still an echo request");
    assert_eq!(
        u16::from_be_bytes([out[38], out[39]]),
        session_id,
        "identifier restored from the session metadata",
    );

    // Independent expectation: the ICMPv4 checksum of the message the frame
    // must now carry, computed from scratch over a locally-built copy with the
    // checksum field zeroed. Nothing here reads the emitted checksum.
    let expected_msg = [
        8u8,
        0,
        0,
        0,
        (session_id >> 8) as u8,
        session_id as u8,
        0x00,
        0x01,
    ];
    let expected_csum = checksum16(&expected_msg);
    assert_eq!(
        u16::from_be_bytes([out[36], out[37]]),
        expected_csum,
        "ICMPv4 checksum equals the independently computed value",
    );
    assert_eq!(
        checksum16(&out[34..]),
        0,
        "ICMPv4 checksum verifies over the emitted message",
    );
}


// #5191 FAIL-ON-REVERT (RFC 792 §Redirect): the metadata identifier restore is
// gated on the identifier-bearing ICMP QUERY types. For an error/control
// message the [l4+4, l4+6) bytes are a gateway address / next-hop MTU / pointer
// / reserved field, never an identifier — and the metadata pseudo-port for such
// a packet is 0 (`parse_flow_ports` declines every non-query type, so the
// GRE-decap inner-meta synthesis in `gre.rs` falls back to `unwrap_or_default`).
// Before #5191 the ungated restore therefore ZEROED the top half of a forwarded
// Redirect's Gateway Internet Address. Reverting the `icmp_identifier_bearing`
// gate in `write_icmp_identifier` turns the gateway assertion RED.
#[test]
fn restore_icmpv4_identifier_skips_a_non_query_type_5191() {
    let router = Ipv4Addr::new(10, 0, 1, 1);
    let host = Ipv4Addr::new(10, 0, 1, 100);
    // ICMP Redirect (type 5). The builder's "id" argument lands on [l4+4,
    // l4+6), which for a Redirect is the HIGH half of the Gateway Internet
    // Address — 192.0 of gateway 192.0.0.1.
    let gateway_high: u16 = 0xc000;

    let frame = build_icmp_frame_v4(router, host, 64, 5, gateway_high);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .unwrap()
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        // What the GRE-decap meta synthesis produces for a non-query ICMP.
        flow_src_port: 0,
        ..UserspaceDpMeta::default()
    };
    let res = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &icmp_test_decision(NatDecision::default()),
        false,
        None,
        0,
    )
    .expect("in-place icmpv4 redirect forward");
    let out = area
        .slice(res.offset as usize, res.len as usize)
        .expect("rewritten frame");

    assert_eq!(out[34], 5, "still a Redirect");
    assert_eq!(
        u16::from_be_bytes([out[38], out[39]]),
        gateway_high,
        "Redirect gateway address must not be overwritten with a pseudo-port",
    );
    assert_eq!(
        checksum16(&out[34..]),
        0,
        "an untouched Redirect keeps its original valid checksum",
    );
}


// #5191 FAIL-ON-REVERT, IPv6 half of the query-type gate. The v6 path DOES have
// an ICMPv6 arm in `recompute_l4_checksum_ipv6`, so before #5191 the corrupted
// message was re-checksummed and left the box VERIFYING — the receiver accepts
// a message whose Maximum Response Delay has been silently zeroed, which is a
// worse outcome than the v4 drop. Reverting the `icmp_identifier_bearing` gate
// turns the delay assertion RED.
#[test]
fn restore_icmpv6_identifier_skips_a_non_query_type_5191() {
    let router: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let group: Ipv6Addr = "ff02::1".parse().unwrap();
    // MLD Query (type 130). [l4+4, l4+6) is the Maximum Response Delay.
    let max_response_delay: u16 = 10_000;

    let frame = build_icmpv6_echo_frame(router, group, 64, 130, max_response_delay);
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .unwrap()
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        flow_src_port: 0,
        ..UserspaceDpMeta::default()
    };
    let res = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        &icmp_test_decision(NatDecision::default()),
        false,
        None,
        0,
    )
    .expect("in-place icmpv6 mld forward");
    let out = area
        .slice(res.offset as usize, res.len as usize)
        .expect("rewritten frame");

    // eth 14 + ipv6 40 => ICMPv6 at 54; delay@58..60.
    assert_eq!(out[54], 130, "still an MLD Query");
    assert_eq!(
        u16::from_be_bytes([out[58], out[59]]),
        max_response_delay,
        "MLD Maximum Response Delay must not be overwritten with a pseudo-port",
    );
}

/// #8890 — a tunnel-marked NAT64 decision must NOT produce a frame.
///
/// The measurement this cell replaces, taken at `c2e0a9ecb` before the gate
/// existed, is the reason it is written this way:
///
/// ```text
/// P8890 tunnel_endpoint_id=7 -> Some(len=58)  control_len=58  IDENTICAL_TO_PLAINTEXT=true
/// P8890   ethertype=0x0800   ipproto@23=0x06
/// ```
///
/// With a tunnel endpoint on the decision the builder returned a frame
/// **byte-identical to the no-tunnel control** — plain IPv4, no encapsulation
/// and no drop. Three outcomes were possible and that was the worst of them:
/// encapsulating would have refuted the finding, `None` would have been
/// fail-closed like #1873, and what actually happened was the inner packet
/// leaving unencrypted on the underlay.
///
/// **THE CONTROL IS LOAD-BEARING AND IS THE FIRST ASSERTION FOR THAT REASON.**
/// Asserting only `is_none()` on the subject is satisfied by a builder that
/// returns `None` for any reason at all — a broken fixture, a bad MAC, a
/// changed meta — so the cell would stay green while measuring nothing. The
/// control is what proves the builder produces a real translated frame from
/// this fixture, and byte-identity to a *working* output is what showed the
/// tunnel field was simply ignored. The only variable between the two arms is
/// `resolution.tunnel_endpoint_id`.
#[test]
fn nat64_8890_tunnel_marked_decision_is_not_emitted_plaintext() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let frame = build_ipv6_tcp_syn_with_mss(client, synthetic, 5000, 443, 1460);

    // CONTROL: identical in every respect except tunnel_endpoint_id == 0.
    let control_decision =
        icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
    assert_eq!(
        control_decision.resolution.tunnel_endpoint_id, 0,
        "control arm must be untunnelled — if the fixture ever starts carrying a \
         tunnel id, both arms would be the subject and the cell would compare \
         nothing"
    );
    let control = build_nat64_forwarded_frame(
        &frame,
        nat64_forward_meta(),
        &control_decision,
        None,
        false,
        &ForwardingState::default(), None)
    .expect(
        "NON-VACUITY: the untunnelled control MUST translate. If this fixture \
         cannot produce a frame, the `is_none()` assertion below is satisfied by \
         the fixture being broken rather than by the #8890 gate, and the cell \
         measures nothing",
    );
    // The control is a real, plain IPv4 frame — this is what "emitted as
    // plaintext" meant when the subject returned these same bytes.
    assert_eq!(
        &control[12..14],
        &0x0800u16.to_be_bytes(),
        "control must be plain IPv4 (ethertype 0x0800) — no encapsulation"
    );
    assert_eq!(
        &control[26..30],
        &pool.octets(),
        "control must be genuinely NAT64-translated, not a passthrough copy"
    );

    // SUBJECT: the same decision with a tunnel endpoint attached.
    //
    // SWEEP THE ID SPACE rather than pinning one value. The first version of
    // this cell used only 7, and the reverse cell used 7 as well, so both arms
    // sat at one point with the controls at 0 — leaving the gate FREE BETWEEN
    // THEM. A reviewer weakened `!= 0` to `> 1` and all four cells survived,
    // which leaks plaintext for endpoint id 1.
    //
    // **1 is not a boundary nobody hits.** `tunnel_endpoint_id` is a u16 whose
    // only reserved value is 0 — ~54 sites use `== 0` / `!= 0` as the
    // has-a-tunnel predicate — so 1 is a perfectly ordinary id and is the
    // natural FIRST one to allocate. A single-tunnel deployment is plausibly
    // exactly the case that would have leaked.
    for id in [1u16, 2, 7, u16::MAX] {
    let mut tunnel_decision =
        icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
    tunnel_decision.resolution.tunnel_endpoint_id = id;

    let subject = build_nat64_forwarded_frame(
        &frame,
        nat64_forward_meta(),
        &tunnel_decision,
        None,
        false,
        &ForwardingState::default(), None);

    assert!(
        subject.is_none(),
        "#8890/#2327: a NAT64 decision whose tunnel endpoint resolves to NO ROW \
         must FAIL CLOSED. §8896 made a RESOLVED endpoint encapsulate, so this \
         arm now measures the residue rather than the whole combination — note \
         the empty `ForwardingState` passed above, which is what makes the id \
         unresolvable. The original measurement still stands: before §8890 the \
         frame was byte-identical to the control above ({} bytes, ethertype \
         0x0800), traffic an operator routed through WireGuard leaving as \
         plaintext on the underlay. The positive half is now \
         `nat64_8896_tunnel_marked_decision_is_encapsulated_not_plaintext`. \
         FAILING ID = {}. Got {:?} bytes.",
        control.len(),
        id,
        subject.as_ref().map(|f| f.len()),
    );
    }
}

/// #8890 — the gate must hold in the REVERSE (v4->v6) direction too.
///
/// **A hostile review proposed this exact weakening and it survived every other
/// cell**: restricting the gate to `meta.addr_family == AF_INET6` — i.e. the
/// forward direction only — left the builder cell above and both dispatcher
/// cells GREEN, because all three drive an IPv6 ingress. Measured, not
/// hypothesised.
///
/// The reverse direction has the same defect and needs the same gate. The
/// builder's v4->v6 arm performs no encapsulation either — `grep
/// 'encap|wg_|gre|tunnel_endpoint'` returns 0 for the WHOLE function, both arms
/// — so a reply toward an IPv6 client reached through a tunnel would leave
/// unencapsulated exactly as the forward packet did. Placing the gate above the
/// family match is what makes one line cover both, and this cell is what stops
/// someone narrowing it to a single arm.
#[test]
fn nat64_8890_gate_holds_in_the_reverse_v4_to_v6_direction() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let orig_sport = 5000u16;
    let translated = 40001u16;

    let reply = build_ipv4_tcp_frame(
        server, pool, 443, translated, 1, 1, crate::tcp_flags::TCP_ACK,
    );
    let fwd = Nat64State::forward_decision(pool, server, translated);
    let rev = fwd.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), orig_sport, 443);
    let info = Nat64ReverseInfo {
        orig_src_v6: client,
        orig_dst_v6: synthetic,
    };

    // CONTROL: untunnelled reverse reply builds a real IPv6 frame.
    let control_decision = icmp_test_decision(rev.clone());
    assert_eq!(
        control_decision.resolution.tunnel_endpoint_id, 0,
        "control arm must be untunnelled, or both arms are the subject"
    );
    let control = build_nat64_forwarded_frame(
        &reply,
        nat64_reverse_meta(),
        &control_decision,
        Some(&info),
        false,
        &ForwardingState::default(), None)
    .expect(
        "NON-VACUITY: the untunnelled reverse control MUST build. The reverse arm          already fails closed without reverse info (#5606), so a broken fixture          here would satisfy the is_none() below for the wrong reason entirely",
    );
    assert_eq!(
        u16::from_be_bytes([control[12], control[13]]),
        0x86dd,
        "control must be a genuine IPv6 reply, so the subject's None is about the          tunnel and not about the reverse translation failing"
    );

    // SUBJECT: same reverse reply, tunnel-marked.
    let mut tunnel_decision = icmp_test_decision(rev);
    // Deliberately 1, not 7: 1 is the natural FIRST endpoint id to allocate and
    // the value a `> 1` off-by-one would let through. The forward cell sweeps
    // {1, 2, 7, u16::MAX}; this arm pins the dangerous end of that range so the
    // reverse direction cannot regress to a two-point fixture either.
    tunnel_decision.resolution.tunnel_endpoint_id = 1;
    let subject = build_nat64_forwarded_frame(
        &reply,
        nat64_reverse_meta(),
        &tunnel_decision,
        Some(&info),
        false,
        &ForwardingState::default(), None);

    assert!(
        subject.is_none(),
        "#8890 must gate the REVERSE (v4->v6) direction as well as the forward          one. The reverse arm encapsulates nothing either, so a tunnel-marked          reply toward an IPv6 client would go out unencapsulated. A gate narrowed          to AF_INET6 survives every other #8890 cell — this is the one that          catches it. Got {:?} bytes.",
        subject.as_ref().map(|f| f.len()),
    );
}

// ===========================================================================
// #8896: NAT64 + native tunnel now COMPOSE. The cells below are the positive
// half; the two #8890 cells above are retained as the fail-closed control for
// the residue (#2327: no endpoint row / unknown mode).
// ===========================================================================

/// Build a ForwardingState carrying one native-GRE endpoint at `id`, plus the
/// physical egress the outer path resolves through.
fn gre_forwarding_8896(id: u16) -> ForwardingState {
    let mut fwd = ForwardingState::default();
    // The decision fixture resolves egress_ifindex=12 / tx_ifindex=11, and the
    // GRE builder refuses a decision whose egress_ifindex disagrees with the
    // endpoint's logical_ifindex. Populate both so the outer MTU resolves.
    for ifx in [11, 12] {
        fwd.egress.insert(
            ifx,
            EgressInterface {
                bind_ifindex: 0,
                vlan_id: 0,
                mtu: 1500,
                src_mac: [0x02, 0, 0, 0, 0, 0x01],
                zone_id: 0,
                redundancy_group: 0,
                primary_v4: Some(Ipv4Addr::new(172, 16, 80, 8)),
                primary_v6: None,
            },
        );
    }
    fwd.tunnel_endpoints.insert(
        id,
        TunnelEndpoint {
            id,
            logical_ifindex: 12,
            mtu: 0,
            interface_label: "gr-0/0/0".into(),
            interface: "gr-0/0/0.0".into(),
            redundancy_group: 0,
            mode: "gre".into(),
            kind: TunnelKind::Gre,
            outer_family: libc::AF_INET,
            source: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
            destination: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            key: 0,
            ttl: 64,
            transport_table: String::new(),
            wg_listen_port: 0,
            clear_dont_fragment_bit: false,
            wg_local_privkey: zeroize::Zeroizing::new([0u8; 32]),
            wg_peers: Vec::new(),
        },
    );
    fwd
}

/// #8896: the composed output is ENCAPSULATED, and specifically it is not the
/// plaintext frame #8890 measured.
///
/// **The control is the same load-bearing one #8890 used, and it is why this
/// cell can tell composition from a no-op.** An `is_some()` assertion on the
/// subject alone is satisfied by a builder that ignored the tunnel field
/// entirely — which is exactly the `c2e0a9ecb` defect, where the tunnel-marked
/// output was byte-identical to the untunnelled control. So the subject must
/// differ from the control AND carry the tunnel's own outer header.
#[test]
fn nat64_8896_tunnel_marked_decision_is_encapsulated_not_plaintext() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let frame = build_ipv6_tcp_syn_with_mss(client, synthetic, 5000, 443, 1460);

    let control_decision = icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
    assert_eq!(control_decision.resolution.tunnel_endpoint_id, 0);
    let control = build_nat64_forwarded_frame(
        &frame,
        nat64_forward_meta(),
        &control_decision,
        None,
        false,
        &ForwardingState::default(), None)
    .expect(
        "NON-VACUITY: the untunnelled control MUST translate, or every comparison \
         below is against an absent frame",
    );

    // Sweep the id space for the same reason #8890 does: a single pinned id
    // leaves the predicate free between the pinned value and 0.
    for id in [1u16, 2, 7, u16::MAX] {
        let fwd = gre_forwarding_8896(id);
        let mut tunnel_decision =
            icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
        tunnel_decision.resolution.tunnel_endpoint_id = id;

        let subject = build_nat64_forwarded_frame(
            &frame,
            nat64_forward_meta(),
            &tunnel_decision,
            None,
            false,
            &fwd, None)
        .unwrap_or_else(|| {
            panic!(
                "#8896: a NAT64 decision routed through a RESOLVED native-GRE \
                 endpoint must now be encapsulated, not dropped. id={id}"
            )
        });

        assert_ne!(
            subject, control,
            "#8896: the tunnel-marked output is BYTE-IDENTICAL to the untunnelled \
             control — the tunnel field was ignored and the inner packet is \
             leaving as plaintext on the underlay. That is the exact \
             `c2e0a9ecb` measurement #8890 gated. id={id}"
        );
        // The outer header is the TUNNEL's: IPv4 outer, protocol 47 (GRE),
        // source and destination from the endpoint row rather than the NAT64
        // pool/server the inner packet carries.
        assert_eq!(
            &subject[12..14],
            &0x0800u16.to_be_bytes(),
            "#8896: outer ethertype must be IPv4 for an AF_INET GRE outer. id={id}"
        );
        assert_eq!(
            subject[23], 47,
            "#8896: outer IP protocol must be 47 (GRE). Got {}. id={id}",
            subject[23]
        );
        assert_eq!(
            &subject[26..30],
            &Ipv4Addr::new(172, 16, 80, 8).octets(),
            "#8896: outer source must be the tunnel endpoint's, not the NAT64 pool. id={id}"
        );
        assert_eq!(
            &subject[30..34],
            &Ipv4Addr::new(203, 0, 113, 9).octets(),
            "#8896: outer destination must be the tunnel endpoint's. id={id}"
        );
        let frag_word = u16::from_be_bytes([subject[20], subject[21]]);
        assert_eq!(
            frag_word & 0x4000,
            0,
            "native GRE outer IPv4 must leave DF clear for underlay fragmentation"
        );
    }
}

/// #8896 / #2327: the fail-closed posture is UNCHANGED for the genuine
/// residue. An endpoint id resolving to no row, or to a row whose mode is
/// neither GRE nor WireGuard, is still dropped rather than emitted.
///
/// This is what `nat64_tunnel_encap_unsupported` counts now that a known mode
/// is no longer part of the unsupported set.
#[test]
fn nat64_8896_unknown_mode_and_missing_row_still_fail_closed() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let frame = build_ipv6_tcp_syn_with_mss(client, synthetic, 5000, 443, 1460);

    for id in [1u16, 2, 7, u16::MAX] {
        let mut decision = icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
        decision.resolution.tunnel_endpoint_id = id;

        // (a) no endpoint row at all.
        assert!(
            build_nat64_forwarded_frame(
                &frame,
                nat64_forward_meta(),
                &decision,
                None,
                false,
                &ForwardingState::default(), None)
            .is_none(),
            "#2327: a tunnel id resolving to NO endpoint row must fail closed. id={id}"
        );

        // (b) a row whose mode is neither GRE nor WireGuard. A fail-OPEN
        // default here would GRE-encapsulate an unrecognised or future mode.
        let mut fwd = gre_forwarding_8896(id);
        fwd.tunnel_endpoints.get_mut(&id).expect("row").mode = "ipsec-vti-future".into();
        fwd.tunnel_endpoints.get_mut(&id).expect("row").kind = TunnelKind::Unknown;
        assert!(
            build_nat64_forwarded_frame(
                &frame,
                nat64_forward_meta(),
                &decision,
                None,
                false,
                &fwd, None)
            .is_none(),
            "#2327: an UNKNOWN tunnel mode must fail closed, not fall back to GRE. id={id}"
        );
    }
}

/// #8896: the composition claims the encapsulators read exactly two meta
/// fields — `addr_family` and `l3_offset`. This binds that claim.
///
/// Every OTHER field is poisoned with a value unlike the real one. After
/// normalizing the generated IPv4 ID and its dependent header checksum, the
/// emitted bytes must remain identical. If a third field is ever read, this
/// reds and the `nat64_translated_meta` doc comment stops being true silently.
#[test]
fn nat64_8896_encap_ignores_every_meta_field_but_family_and_l3() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let frame = build_ipv6_tcp_syn_with_mss(client, synthetic, 5000, 443, 1460);
    let fwd = gre_forwarding_8896(7);
    let mut decision = icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
    decision.resolution.tunnel_endpoint_id = 7;

    let clean =
        build_nat64_forwarded_frame(&frame, nat64_forward_meta(), &decision, None, false, &fwd, None)
            .expect("NON-VACUITY: the clean arm must encapsulate or there is nothing to compare");

    let mut poisoned = nat64_forward_meta();
    poisoned.ingress_ifindex = 0xDEAD;
    poisoned.ingress_vlan_id = 4094;
    poisoned.ingress_pcp = 7;
    poisoned.ingress_vlan_present = 1;
    poisoned.l4_offset = 0xFFFF;
    poisoned.payload_offset = 0xFFFF;
    poisoned.pkt_len = 0xFFFF;
    poisoned.tcp_flags = 0xFF;
    poisoned.meta_flags = 0xFF;
    poisoned.dscp = 0x3F;
    poisoned.flow_src_port = 0xFFFF;
    poisoned.flow_dst_port = 0xFFFF;

    let out = build_nat64_forwarded_frame(&frame, poisoned, &decision, None, false, &fwd, None)
        .expect("the poisoned arm must still encapsulate — only unread fields were changed");

    fn inner_ipv4_l3_offset(frame: &[u8]) -> usize {
        let outer_l3 = frame_l3_offset(frame).expect("encapsulated frame has an outer L3 header");
        let outer_ihl = usize::from(frame[outer_l3] & 0x0f) * 4;
        let gre_start = outer_l3 + outer_ihl;
        assert!(frame.get(gre_start..gre_start + 4).is_some(), "GRE base header exists");
        gre_start + 4
    }

    let clean_inner_l3 = inner_ipv4_l3_offset(&clean);
    let out_inner_l3 = inner_ipv4_l3_offset(&out);
    assert_eq!(clean_inner_l3, out_inner_l3);
    for (label, frame, inner_l3) in [
        ("clean", clean.as_slice(), clean_inner_l3),
        ("poisoned", out.as_slice(), out_inner_l3),
    ] {
        let ip = frame
            .get(inner_l3..inner_l3 + 20)
            .expect("encapsulated inner IPv4 header exists");
        assert_eq!(ip[0] >> 4, 4, "{label} inner packet is IPv4");
        assert_eq!(usize::from(ip[0] & 0x0f) * 4, 20, "{label} inner IHL");
        assert_ne!(
            u16::from_be_bytes([ip[4], ip[5]]),
            0,
            "{label} inner IPv4 ID is nonzero",
        );
        assert_eq!(checksum16(ip), 0, "{label} inner IPv4 checksum is valid");
    }

    // The GRE outer and translated IPv4 inner each get an advancing ID.
    // Normalize both IDs and their dependent checksums so this comparison
    // remains focused on metadata independence.
    let mut clean_normalized = clean.clone();
    let mut out_normalized = out.clone();
    for (frame, inner_l3) in [
        (&mut clean_normalized, clean_inner_l3),
        (&mut out_normalized, out_inner_l3),
    ] {
        let outer_l3 = frame_l3_offset(frame).expect("outer L3 exists");
        frame[outer_l3 + 4..outer_l3 + 6].fill(0);
        frame[outer_l3 + 10..outer_l3 + 12].fill(0);
        frame[inner_l3 + 4..inner_l3 + 6].fill(0);
        frame[inner_l3 + 10..inner_l3 + 12].fill(0);
    }
    assert_eq!(
        out_normalized, clean_normalized,
        "#8896: poisoning a meta field OTHER than addr_family/l3_offset changed the \
         emitted frame, so the tunnel encapsulators read more of `meta` than \
         `nat64_translated_meta` rebuilds. That function's claim — and the #8890 \
         doc comment's list of three `addr_family` sites — is now incomplete"
    );
}

/// #8896: the composition must hold in the REVERSE (v4->v6) direction too.
///
/// This cell exists for the reason the #8890 reverse cell exists, restated for
/// the positive half: **a composition narrowed to the forward direction
/// survives every other #8896 cell.** All three above drive v6->v4 ingress, so
/// an `addr_family` rebuild that only handled `AF_INET6` — or a tunnel
/// post-pass reached only from the forward arm — would pass them all and drop
/// (or leak) every reply toward an IPv6 client.
#[test]
fn nat64_8896_encapsulates_the_reverse_v4_to_v6_direction() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let orig_sport = 5000u16;
    let translated = 40001u16;

    let reply = build_ipv4_tcp_frame(
        server,
        pool,
        443,
        translated,
        1,
        1,
        crate::tcp_flags::TCP_ACK,
    );
    let fwd_state = Nat64State::forward_decision(pool, server, translated);
    let rev = fwd_state.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), orig_sport, 443);
    let info = Nat64ReverseInfo {
        orig_src_v6: client,
        orig_dst_v6: synthetic,
    };

    // CONTROL: the untunnelled reverse reply is a real, plain IPv6 frame.
    let control = build_nat64_forwarded_frame(
        &reply,
        nat64_reverse_meta(),
        &icmp_test_decision(rev.clone()),
        Some(&info),
        false,
        &ForwardingState::default(), None)
    .expect("NON-VACUITY: the untunnelled reverse control MUST build");
    assert_eq!(
        u16::from_be_bytes([control[12], control[13]]),
        0x86dd,
        "CONTROL: the reverse arm must produce a genuine IPv6 reply, or the \
         comparison below is against a broken fixture"
    );

    // SUBJECT: id 1 — the natural first id and the value a `> 1` off-by-one
    // lets through, matching the reverse #8890 cell's choice.
    let tunnel_id = 1u16;
    let gre = gre_forwarding_8896(tunnel_id);
    let mut tunnel_decision = icmp_test_decision(rev);
    tunnel_decision.resolution.tunnel_endpoint_id = tunnel_id;

    let subject = build_nat64_forwarded_frame(
        &reply,
        nat64_reverse_meta(),
        &tunnel_decision,
        Some(&info),
        false,
        &gre, None)
    .expect(
        "#8896: the REVERSE (v4->v6) NAT64 direction through a resolved native-GRE \
         endpoint must encapsulate. If this is None while the forward cells pass, \
         the composition was wired into the forward arm only",
    );

    assert_ne!(
        subject, control,
        "#8896 reverse: the tunnel-marked reply is byte-identical to the \
         untunnelled control — the reply is leaving as plaintext on the underlay"
    );
    // The outer header is the tunnel's IPv4 outer even though the INNER packet
    // is now IPv6 — which is the whole point of rebuilding `addr_family`.
    assert_eq!(
        &subject[12..14],
        &0x0800u16.to_be_bytes(),
        "#8896 reverse: outer ethertype must be IPv4 (the GRE outer family), not \
         the inner IPv6 family"
    );
    assert_eq!(
        subject[23], 47,
        "#8896 reverse: outer IP protocol must be 47 (GRE). Got {}",
        subject[23]
    );
    assert_eq!(
        &subject[30..34],
        &Ipv4Addr::new(203, 0, 113, 9).octets(),
        "#8896 reverse: outer destination must be the tunnel endpoint's"
    );
}

#[test]
fn nat64_v4_reply_fragments_at_ipv6_egress_mtu_13943() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let mut reply = build_ipv4_tcp_frame(server, pool, 443, 40001, 1, 1, 0x10);
    reply.resize(14 + 1500, 0x5a);
    reply[16..18].copy_from_slice(&1500u16.to_be_bytes());
    reply[18..20].copy_from_slice(&0x4242u16.to_be_bytes());
    reply[20..22].copy_from_slice(&0u16.to_be_bytes());
    reply[24..26].fill(0);
    let ip_sum = checksum16(&reply[14..34]);
    reply[24..26].copy_from_slice(&ip_sum.to_be_bytes());
    let forward = Nat64State::forward_decision(pool, server, 40001);
    let decision = icmp_test_decision(
        forward.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 5000, 443),
    );
    let reverse = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    let frames = build_nat64_forwarded_frames(
        &reply, nat64_reverse_meta(), &decision, Some(&reverse), false,
        &ForwardingState::default(), 0, 1500, None).map(|frames| frames.into_iter().map(|(frame, _)| frame).collect::<Vec<_>>()).expect("NAT64 reverse frames");
    assert!(frames.len() >= 2, "oversize DF-clear v4 reply must be fragmented");
    for frame in &frames {
        let ip = &frame[14..];
        let total = 40 + u16::from_be_bytes([ip[4], ip[5]]) as usize;
        assert!(total <= 1500, "translated fragment exceeds IPv6 egress MTU");
        assert_eq!(ip[6], 44, "IPv6 fragment header required");
    }
}

#[test]
fn nat64_v4_fragment_accounts_for_ipv6_fragment_header_budget_13943() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let mut reply = build_ipv4_tcp_frame(server, pool, 443, 40001, 1, 1, 0x10);
    reply.resize(14 + 1476, 0x5a);
    reply[16..18].copy_from_slice(&1476u16.to_be_bytes());
    reply[18..20].copy_from_slice(&0x4242u16.to_be_bytes());
    reply[20..22].copy_from_slice(&0x2000u16.to_be_bytes());
    reply[24..26].fill(0);
    let ip_sum = checksum16(&reply[14..34]);
    reply[24..26].copy_from_slice(&ip_sum.to_be_bytes());

    let forward = Nat64State::forward_decision(pool, server, 40001);
    let decision = icmp_test_decision(
        forward.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 5000, 443),
    );
    let reverse = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    let full = build_nat64_forwarded_frame(
        &reply, nat64_reverse_meta(), &decision, Some(&reverse), false,
        &ForwardingState::default(), None).expect("single translated IPv6 fragment before MTU split");
    assert_eq!(full[20], 44, "IPv4 first fragment must translate with Fragment Header");
    assert_eq!(u32::from_be_bytes(full[58..62].try_into().unwrap()), 0x4242);
    let frames = build_nat64_forwarded_frames(
        &reply, nat64_reverse_meta(), &decision, Some(&reverse), false,
        &ForwardingState::default(), 0, 1500, None).map(|frames| frames.into_iter().map(|(frame, _)| frame).collect::<Vec<_>>()).expect("re-fragmented translated IPv6 frames");
    assert_eq!(frames.len(), 2, "a 1476-byte IPv4 fragment grows to 1504 bytes");

    let mut reassembled = Vec::new();
    for (index, frame) in frames.iter().enumerate() {
        let ip = &frame[14..];
        let total = 40 + u16::from_be_bytes([ip[4], ip[5]]) as usize;
        assert!(total <= 1500, "translated fragment exceeds IPv6 egress MTU");
        assert_eq!(ip[6], 44);
        let frag = &ip[40..48];
        assert_eq!(frag[0], crate::ip_proto::PROTO_TCP);
        assert_eq!(u32::from_be_bytes(frag[4..8].try_into().unwrap()), 0x4242);
        let word = u16::from_be_bytes([frag[2], frag[3]]);
        assert_eq!(usize::from(word >> 3) * 8, index * 1448);
        assert!(word & 1 != 0, "both outputs continue the original datagram");
        reassembled.extend_from_slice(&ip[48..total]);
    }
    assert_eq!(reassembled, full[62..], "fragments reassemble exactly");
    let mut fitting = reply.clone();
    fitting.resize(14 + 1480, 0x5a);
    fitting[16..18].copy_from_slice(&1480u16.to_be_bytes());
    fitting[20..22].copy_from_slice(&0u16.to_be_bytes());
    fitting[24..26].fill(0);
    let ip_sum = checksum16(&fitting[14..34]);
    fitting[24..26].copy_from_slice(&ip_sum.to_be_bytes());
    let fitting_frames = build_nat64_forwarded_frames(
        &fitting, nat64_reverse_meta(), &decision, Some(&reverse), false,
        &ForwardingState::default(), 0, 1500, None).map(|frames| frames.into_iter().map(|(frame, _)| frame).collect::<Vec<_>>()).expect("within-budget translated reply");
    assert_eq!(fitting_frames.len(), 1);
    assert_eq!(fitting_frames[0][20], crate::ip_proto::PROTO_TCP);
    assert_eq!(
        40 + u16::from_be_bytes([fitting_frames[0][18], fitting_frames[0][19]]) as usize,
        1500,
        "within-budget control exactly fills the IPv6 MTU"
    );
}
#[test]
fn nat64_v4_reply_fragments_at_sub1280_ipv6_egress_mtu_14658() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let make_reply = |total_len: usize| {
        let mut reply = build_ipv4_tcp_frame(server, pool, 443, 40001, 1, 1, 0x10);
        reply.resize(14 + total_len, 0x5a);
        reply[16..18].copy_from_slice(&(total_len as u16).to_be_bytes());
        reply[18..20].copy_from_slice(&0x4242u16.to_be_bytes());
        reply[20..22].copy_from_slice(&0u16.to_be_bytes());
        reply[24..26].fill(0);
        let ip_sum = checksum16(&reply[14..34]);
        reply[24..26].copy_from_slice(&ip_sum.to_be_bytes());
        reply
    };
    let forward = Nat64State::forward_decision(pool, server, 40001);
    let decision = icmp_test_decision(
        forward.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 5000, 443),
    );
    let reverse = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };

    // A 1220-byte DF-clear IPv4 reply translates to a 1240-byte IPv6
    // packet. At a 1200-byte egress MTU (e.g. a tunnel inner MTU below
    // the IPv6 1280 link minimum) it must fragment at 1200, not at the
    // floored 1280: pre-fix this emitted one 1248-byte atomic fragment.
    let reply = make_reply(1220);
    let full = build_nat64_forwarded_frame(
        &reply, nat64_reverse_meta(), &decision, Some(&reverse), false,
        &ForwardingState::default(), None).expect("single translated IPv6 packet before MTU split");
    assert_eq!(full.len(), 14 + 1240);
    assert_eq!(full[20], crate::ip_proto::PROTO_TCP);
    let frames = build_nat64_forwarded_frames(
        &reply, nat64_reverse_meta(), &decision, Some(&reverse), false,
        &ForwardingState::default(), 0, 1200, None).map(|frames| frames.into_iter().map(|(frame, _)| frame).collect::<Vec<_>>()).expect("NAT64 reverse frames at sub-1280 MTU");
    assert_eq!(frames.len(), 2, "1240-byte translated packet must split at 1200");
    let mut reassembled = Vec::new();
    let mut ident = None;
    for (index, frame) in frames.iter().enumerate() {
        let ip = &frame[14..];
        let total = 40 + u16::from_be_bytes([ip[4], ip[5]]) as usize;
        assert!(total <= 1200, "fragment {index} exceeds sub-1280 egress MTU: {total}");
        assert_eq!(ip[6], 44, "IPv6 fragment header required");
        let frag = &ip[40..48];
        let word = u16::from_be_bytes([frag[2], frag[3]]);
        assert_eq!(usize::from(word >> 3) * 8, index * 1152);
        assert_eq!(word & 1 != 0, index == 0, "only the first fragment has M set");
        let this_ident = u32::from_be_bytes(frag[4..8].try_into().unwrap());
        assert_eq!(ident.get_or_insert(this_ident), &this_ident);
        reassembled.extend_from_slice(&ip[48..total]);
    }
    assert_eq!(reassembled, full[54..], "fragments reassemble exactly");

    // Larger packet: a 1480-byte reply translates to 1500 bytes and must
    // also fragment at 1200, not emit a 1280-byte first fragment.
    let large = make_reply(1480);
    let large_frames = build_nat64_forwarded_frames(
        &large, nat64_reverse_meta(), &decision, Some(&reverse), false,
        &ForwardingState::default(), 0, 1200, None).map(|frames| frames.into_iter().map(|(frame, _)| frame).collect::<Vec<_>>()).expect("large NAT64 reverse frames at sub-1280 MTU");
    assert_eq!(large_frames.len(), 2);
    for (index, frame) in large_frames.iter().enumerate() {
        let ip = &frame[14..];
        let total = 40 + u16::from_be_bytes([ip[4], ip[5]]) as usize;
        assert!(total <= 1200, "large fragment {index} exceeds egress MTU: {total}");
    }

    // Control: a reply whose translation fits 1200 stays a single
    // unfragmented packet (no gratuitous fragment header).
    let fitting_frames = build_nat64_forwarded_frames(
        &make_reply(1100), nat64_reverse_meta(), &decision, Some(&reverse), false,
        &ForwardingState::default(), 0, 1200, None).map(|frames| frames.into_iter().map(|(frame, _)| frame).collect::<Vec<_>>()).expect("within-budget translated reply at sub-1280 MTU");
    assert_eq!(fitting_frames.len(), 1);
    assert_eq!(fitting_frames[0][20], crate::ip_proto::PROTO_TCP);
    assert_eq!(
        40 + u16::from_be_bytes([fitting_frames[0][18], fitting_frames[0][19]]) as usize,
        1120,
    );
}

#[test]
fn nat64_v4_reply_too_small_ipv6_egress_mtu_fails_closed_14658() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let mut reply = build_ipv4_tcp_frame(server, pool, 443, 40001, 1, 1, 0x10);
    reply.resize(14 + 1220, 0x5a);
    reply[16..18].copy_from_slice(&1220u16.to_be_bytes());
    reply[20..22].copy_from_slice(&0u16.to_be_bytes());
    reply[24..26].fill(0);
    let ip_sum = checksum16(&reply[14..34]);
    reply[24..26].copy_from_slice(&ip_sum.to_be_bytes());
    let forward = Nat64State::forward_decision(pool, server, 40001);
    let decision = icmp_test_decision(
        forward.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 5000, 443),
    );
    let reverse = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    // 48 bytes cannot carry the 40-byte base + 8-byte fragment header
    // plus an 8-byte-aligned data chunk; fail closed like the IPv4
    // sibling instead of looping on a zero-length chunk.
    assert!(build_nat64_forwarded_frames(
        &reply, nat64_reverse_meta(), &decision, Some(&reverse), false,
        &ForwardingState::default(), 0, 48, None).map(|frames| frames.into_iter().map(|(frame, _)| frame).collect::<Vec<_>>()).is_none());
}

// #10729 X2-F6 RED cell 6: MSS clamp must not rewrite through AH. A v6+AH+TCP
// SYN carrying MSS 1460 with selected MSS 536 must keep its MSS bytes after
// the in-place rewrite (any rewrite breaks the AH ICV). Pre-fix the inner
// TCP was clamped exactly like cleartext.
#[test]
fn rewrite_in_place_leaves_mss_untouched_through_ah_10729() {
    let src_ip = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let dst_ip = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x86dd,
    );
    // IPv6 base header, nexthdr = AH(51), payload = AH(12) + TCP(24).
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00, 0x00, 36, 51, 64]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    // AH header: next = TCP(6), len = 1 ((1+2)*4 = 12 bytes).
    frame.extend_from_slice(&[6, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2]);
    // TCP SYN with MSS option (kind=2, len=4, value=1460).
    let mut tcp = vec![0u8; 24];
    tcp[0..2].copy_from_slice(&12345u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
    tcp[13] = 0x02;
    tcp[12] = 0x60; // data offset: 24-byte header (MSS option present)
    tcp[20..24].copy_from_slice(&[2, 4, 0x05, 0xb4]);
    frame.extend_from_slice(&tcp);

    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 14 + 40 + 12,
        addr_family: libc::AF_INET6 as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        tcp_flags: 0x02,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision { resolution: ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 12,
        tx_ifindex: 11,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V6(dst_ip)),
        neighbor_mac: Some([0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]),
        src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }, nat: NatDecision::default(), install_table_domain: 0, install_table_check: 0 };
    let rewrite_result = rewrite_forwarded_frame_in_place(
        &area,
        XdpDesc { addr: 0, len: frame.len() as u32, options: 0 },
        meta,
        &decision,
        false,
        None,
        536,
    )
    .expect("in-place v6+AH forward");
    let out = area
        .slice(rewrite_result.offset as usize, rewrite_result.len as usize)
        .expect("rewritten frame");
    // TCP header starts at 14 + 40 + 12 = 66; MSS value at +20.
    assert_eq!(
        &out[66 + 20..66 + 24],
        &[2, 4, 0x05, 0xb4],
        "MSS must be untouched through AH (ICV break otherwise)"
    );
}

// #14115: a GRE/WG-decapsulated reverse NAT64 non-first fragment carries its
// REAL protocol (UDP) in meta (parse_inner_protocol_and_offsets reads the IPv4
// Protocol byte), unlike a direct-XDP non-first fragment whose shim meta
// carries the 255 no-L4 sentinel. build_nat64_inner_frame must skip the L4
// port/identifier rewrite on the translated non-first output: its bytes after
// the inserted IPv6 Fragment Header are opaque payload. On master the fall-
// through to apply_nat64_port_translation overwrites payload[0..4] as UDP
// ports and payload[6..8] as an apparent UDP checksum.
#[test]
fn nat64_14115_reverse_nonfirst_decapped_payload_not_treated_as_ports() {
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let translated = 40001u16;
    let orig_sport = 5000u16;
    let payload: &[u8] = &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00];
    let build_frame = |proto_meta: u8| {
        let mut frame = vec![0u8; 14 + 20 + payload.len()];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        let total = (20 + payload.len()) as u16;
        frame[16..18].copy_from_slice(&total.to_be_bytes());
        frame[18..20].copy_from_slice(&0x4242u16.to_be_bytes());
        frame[20..22].copy_from_slice(&0x00b9u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = PROTO_UDP;
        frame[26..30].copy_from_slice(&server.octets());
        frame[30..34].copy_from_slice(&pool.octets());
        let csum = checksum16(&frame[14..34]);
        frame[24..26].copy_from_slice(&csum.to_be_bytes());
        frame[34..].copy_from_slice(payload);
        let mut meta = nat64_reverse_meta();
        meta.protocol = proto_meta;
        (frame, meta)
    };
    let fwd = Nat64State::forward_decision(pool, server, translated);
    let rev = fwd.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), orig_sport, 443);
    assert_eq!(rev.rewrite_dst_port, Some(orig_sport));
    let decision = icmp_test_decision(rev);
    let info = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    let (frame, meta) = build_frame(PROTO_UDP);
    let out = build_nat64_forwarded_frame(&frame, meta, &decision, Some(&info), false, &ForwardingState::default(), None)
        .expect("#14115: reverse non-first fragment L3-translates");
    assert_eq!(out[20], 44, "output carries an IPv6 Fragment Header");
    assert_eq!(&out[22..38], &synthetic.octets(), "src restored to synthetic server");
    assert_eq!(&out[38..54], &client.octets(), "dst restored to original client");
    assert_eq!(&out[62..], payload, "#14115: non-first payload must be verbatim, not overwritten as UDP ports/checksum");
    let (frame2, meta2) = build_frame(255);
    let out2 = build_nat64_forwarded_frame(&frame2, meta2, &decision, Some(&info), false, &ForwardingState::default(), None)
        .expect("#14115: sentinel reverse non-first fragment L3-translates");
    assert_eq!(&out2[62..], payload, "#14115: sentinel control payload verbatim");
}

// #14115/#14114 combined on the merged slow path: forward decapped meta
// (real UDP) cannot regress the fast-path early-return, and the slow-path
// L3 builder — which after #14114 owns the recorded-decision non-first
// case — translates L3-only with preserved TTL instead of #14115's
// original fail-closed drop, never treating payload as L4. Missing
// reverse metadata still fails closed (#14114's control).
#[test]
fn nat64_14115_forward_nonfirst_and_slow_path_do_not_touch_payload() {
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let payload: &[u8] = &[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let mut frame = vec![0u8; 14 + 40 + 8 + payload.len()];
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    frame[14] = 0x60;
    frame[18..20].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame[20] = 44;
    frame[21] = 64;
    frame[22..38].copy_from_slice(&client.octets());
    frame[38..54].copy_from_slice(&synthetic.octets());
    frame[54] = PROTO_UDP;
    frame[56..58].copy_from_slice(&((100u16 << 3) | 1).to_be_bytes());
    frame[58..62].copy_from_slice(&0x1234u32.to_be_bytes());
    frame[62..].copy_from_slice(payload);
    let mut meta = nat64_forward_meta();
    meta.protocol = PROTO_UDP;
    let decision = icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
    let out = build_nat64_forwarded_frame(&frame, meta, &decision, None, false, &ForwardingState::default(), None)
        .expect("forward non-first translates");
    assert_eq!(&out[34..], payload, "forward non-first payload verbatim");
    // #14114: v6->v4 preserve-TTL L3-only translation. Input: 40B v6 +
    // 8B Fragment Header (offset 100<<3, MF=1, ident 0x1234) + payload,
    // Hop Limit 64. Output: 20B v4, ident 0x1234 low16, frag word
    // MF|100, TTL preserved, pool/server addresses, verbatim payload.
    let slow = build_nat64_l3_packet_for_slow_path(&frame, nat64_forward_meta(), &decision, None, false)
        .expect("#14114: slow path L3-translates a v6 non-first fragment");
    assert_eq!(slow[0], 0x45);
    assert_eq!(&slow[4..6], &[0x12, 0x34], "#14114: v4 ident = v6 ident low 16 bits");
    assert_eq!(&slow[6..8], &[0x20, 0x64], "#14114: MF + offset 100 preserved");
    assert_eq!(slow[8], 64, "#14114: Hop Limit preserved for kernel FIB decrement");
    assert_eq!(slow[9], PROTO_UDP);
    assert_eq!(&slow[12..16], &pool.octets());
    assert_eq!(&slow[16..20], &server.octets());
    assert_eq!(&slow[20..], payload, "#14115/#14114: slow-path payload must be verbatim, never ports/checksum");
    let mut v4frame = vec![0u8; 14 + 20 + payload.len()];
    v4frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    v4frame[14] = 0x45;
    v4frame[16..18].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    v4frame[18..20].copy_from_slice(&0x4242u16.to_be_bytes());
    v4frame[20..22].copy_from_slice(&0x00b9u16.to_be_bytes());
    v4frame[22] = 64;
    v4frame[23] = PROTO_UDP;
    v4frame[26..30].copy_from_slice(&server.octets());
    v4frame[30..34].copy_from_slice(&pool.octets());
    let csum = checksum16(&v4frame[14..34]);
    v4frame[24..26].copy_from_slice(&csum.to_be_bytes());
    v4frame[34..].copy_from_slice(payload);
    let fwd = Nat64State::forward_decision(pool, server, 40001);
    let rev = fwd.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 5000, 443);
    let rdecision = icmp_test_decision(rev);
    let info = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    let mut rmeta = nat64_reverse_meta();
    rmeta.protocol = PROTO_UDP;
    // #14114: v4->v6 preserve-TTL L3-only translation. Input v4 frag word
    // 0x00b9 = offset 185, MF=0, ident 0x4242, TTL 64. Output: 40B v6 +
    // 8B Fragment Header (offset 185<<3, ident 0x4242 zero-extended),
    // Hop Limit preserved, restored reverse endpoints, verbatim payload.
    let rslow = build_nat64_l3_packet_for_slow_path(&v4frame, rmeta, &rdecision, Some(&info), false)
        .expect("#14114: slow path L3-translates a v4 non-first fragment");
    assert_eq!(rslow[6], 44, "#14114: output carries an IPv6 Fragment Header");
    assert_eq!(rslow[7], 64, "#14114: TTL preserved for kernel FIB decrement");
    assert_eq!(&rslow[8..24], &synthetic.octets(), "#14114: src restored to synthetic server");
    assert_eq!(&rslow[24..40], &client.octets(), "#14114: dst restored to original client");
    assert_eq!(&rslow[42..44], &(185u16 << 3).to_be_bytes(), "#14114: v6 frag offset from v4 word");
    assert_eq!(&rslow[44..48], &0x4242u32.to_be_bytes(), "#14114: v6 ident = zero-extended v4 ident");
    assert_eq!(&rslow[48..], payload, "#14115/#14114: slow-path payload must be verbatim, never ports/checksum");
    assert!(
        build_nat64_l3_packet_for_slow_path(&v4frame, rmeta, &rdecision, None, false).is_none(),
        "#14114: slow path still fails closed without Nat64ReverseInfo"
    );
}

// #14305: a non-first fragment whose meta.addr_family is neither AF_INET
// nor AF_INET6 must fail closed via the slow-path builder's
// `_ => return None` match arm. This pins the reachable fail-closed path
// that the removed dead guard (non-IP family AND
// `is_non_first_fragment(packet, meta.addr_family)`, which is always
// `false` for non-IP families) falsely claimed to provide. Both wire
// shapes are covered: a v6 Fragment-header packet and a v4 offset packet.
#[test]
fn nat64_14305_slow_path_nonfirst_non_ip_family_fails_closed() {
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let payload: &[u8] = &[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let decision = icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
    // IPv6 non-first fragment wire bytes (Fragment Header offset 100, MF=1),
    // identical in shape to the #14114 slow-path fixture above.
    let mut v6frame = vec![0u8; 14 + 40 + 8 + payload.len()];
    v6frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    v6frame[14] = 0x60;
    v6frame[18..20].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    v6frame[20] = 44;
    v6frame[21] = 64;
    v6frame[22..38].copy_from_slice(&client.octets());
    v6frame[38..54].copy_from_slice(&synthetic.octets());
    v6frame[54] = PROTO_UDP;
    v6frame[56..58].copy_from_slice(&((100u16 << 3) | 1).to_be_bytes());
    v6frame[58..62].copy_from_slice(&0x1234u32.to_be_bytes());
    v6frame[62..].copy_from_slice(payload);
    let mut bad_meta = nat64_forward_meta();
    bad_meta.addr_family = 0;
    bad_meta.protocol = PROTO_UDP;
    assert!(
        build_nat64_l3_packet_for_slow_path(&v6frame, bad_meta, &decision, None, false).is_none(),
        "#14305: v6 non-first fragment with non-IP meta family must fail closed"
    );
    // IPv4 non-first fragment wire bytes (frag word 0x00b9 = offset 185).
    let mut v4frame = vec![0u8; 14 + 20 + payload.len()];
    v4frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    v4frame[14] = 0x45;
    v4frame[16..18].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    v4frame[18..20].copy_from_slice(&0x4242u16.to_be_bytes());
    v4frame[20..22].copy_from_slice(&0x00b9u16.to_be_bytes());
    v4frame[22] = 64;
    v4frame[23] = PROTO_UDP;
    v4frame[26..30].copy_from_slice(&server.octets());
    v4frame[30..34].copy_from_slice(&pool.octets());
    let csum = checksum16(&v4frame[14..34]);
    v4frame[24..26].copy_from_slice(&csum.to_be_bytes());
    v4frame[34..].copy_from_slice(payload);
    let fwd = Nat64State::forward_decision(pool, server, 40001);
    let rev = fwd.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 5000, 443);
    let rdecision = icmp_test_decision(rev);
    let info = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    let mut bad_rmeta = nat64_reverse_meta();
    bad_rmeta.addr_family = 0;
    bad_rmeta.protocol = PROTO_UDP;
    assert!(
        build_nat64_l3_packet_for_slow_path(&v4frame, bad_rmeta, &rdecision, Some(&info), false)
            .is_none(),
        "#14305: v4 non-first fragment with non-IP meta family must fail closed"
    );
}

// #15956: reused-buffer NAT64 builds publish spare capacity instead of
// zero-filling it (`extend_pooled_for_build`). The builders' contract is
// that every byte in `0..written` is initialized by the translator, so a
// buffer poisoned with 0xEE beyond the written length MUST produce
// byte-identical output to the zero-filled build (modulo the
// process-global fragment Identification). If a translator ever read an
// unwritten `dst` byte, 0xEE would leak into the published prefix here.
// The pool is thread-local and tests in this binary run serialized by
// the harness invocation; each cell clears it first for isolation.
#[test]
fn nat64_15956_spare_capacity_build_is_byte_identical_with_poisoned_tail() {
    use crate::afxdp::cos::redirect_pool;
    redirect_pool::clear_for_test();

    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);

    // Forward (v6->v4, first fragment) via the production wrapper: this
    // exercises the frame/mod.rs spare-capacity site end to end.
    let frame = build_ipv6_tcp_syn_with_mss(client, synthetic, 5000, 443, 1460);
    let decision = icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
    let mut want = build_nat64_forwarded_frame(
        &frame, nat64_forward_meta(), &decision, None, false, &ForwardingState::default(), None)
    .expect("zero-filled forward build");
    // Poison the pool: recycle a 0xEE-filled buffer at the build capacity,
    // then rebuild. The published prefix must not contain the poison. The
    // IPv4 Identification (frame bytes 18..20) and its header checksum
    // (24..26) come from the shared datagram Identification sequence for this
    // fragmentable size, so they legitimately differ between two builds;
    // mask them exactly like the existing differential test does.
    let capacity = frame.len() + 4;
    redirect_pool::recycle_vec(vec![0xEEu8; capacity]);
    let mut got = build_nat64_forwarded_frame(
        &frame, nat64_forward_meta(), &decision, None, false, &ForwardingState::default(), None)
    .expect("spare-capacity forward build");
    want[18..20].fill(0);
    want[24..26].fill(0);
    got[18..20].fill(0);
    got[24..26].fill(0);
    assert_eq!(got, want, "#15956: forward build leaked unwritten spare-capacity bytes");
    assert!(!got.contains(&0xEE), "#15956: poison byte in forward output");

    // Reverse (v4->v6) via the production wrapper (frame/mod.rs third site).
    let fwd = Nat64State::forward_decision(pool, server, 40001);
    let rev = fwd.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 5000, 443);
    let rdecision = icmp_test_decision(rev);
    let info = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    let reply = build_ipv4_tcp_frame(server, pool, 443, 40001, 1, 1, 0x10);
    let want_rev = build_nat64_forwarded_frame(
        &reply, nat64_reverse_meta(), &rdecision, Some(&info), false, &ForwardingState::default(), None)
    .expect("zero-filled reverse build");
    redirect_pool::recycle_vec(vec![0xEEu8; reply.len() + 44]);
    let got_rev = build_nat64_forwarded_frame(
        &reply, nat64_reverse_meta(), &rdecision, Some(&info), false, &ForwardingState::default(), None)
    .expect("spare-capacity reverse build");
    assert_eq!(got_rev, want_rev, "#15956: reverse build leaked unwritten spare-capacity bytes");
}

// #15956 measurement (not a gate): production-path NAT64 build ns/pkt at
// 64/512/1460B payloads, through `build_nat64_forwarded_frame`. Run with:
//   cargo test --release nat64_15956_build_bench -- --ignored --nocapture --test-threads=1
#[test]
#[ignore = "MEASUREMENT: NAT64 build ns/pkt (#15956); prints numbers, asserts nothing"]
fn nat64_15956_build_bench() {
    use std::time::Instant;
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let decision = icmp_test_decision(Nat64State::forward_decision(pool, server, 40001));
    let rev = Nat64State::forward_decision(pool, server, 40001)
        .reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 5000, 443);
    let rdecision = icmp_test_decision(rev);
    let info = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    for payload_len in [64usize, 512, 1460] {
        let mut frame = Vec::new();
        write_eth_header(&mut frame, [0xaa; 6], [0xbb; 6], 0, 0x86dd);
        let plen = (20 + payload_len) as u16;
        frame.extend_from_slice(&[0x60, 0, 0, 0, (plen >> 8) as u8, plen as u8, PROTO_TCP, 64]);
        frame.extend_from_slice(&client.octets());
        frame.extend_from_slice(&synthetic.octets());
        frame.extend_from_slice(&12345u16.to_be_bytes());
        frame.extend_from_slice(&80u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0]);
        frame.extend_from_slice(&vec![0x5au8; payload_len]);
        recompute_l4_checksum_ipv6(&mut frame[14..], 40, PROTO_TCP).expect("v6 sum");
        let iters = 50_000u32;
        for _ in 0..1000 {
            let _ = build_nat64_forwarded_frame(&frame, nat64_forward_meta(), &decision, None, false, &ForwardingState::default(), None);
        }
        let t0 = Instant::now();
        let mut sink = 0usize;
        for _ in 0..iters {
            let out = build_nat64_forwarded_frame(&frame, nat64_forward_meta(), &decision, None, false, &ForwardingState::default(), None).expect("build");
            sink = sink.wrapping_add(out.len());
            std::hint::black_box(&out);
            crate::afxdp::cos::redirect_pool::recycle(out);
        }
        eprintln!("15956-BENCH v6to4 payload={payload_len} frame={} ns/pkt={:.1} sink={sink}", frame.len(), t0.elapsed().as_nanos() as f64 / iters as f64);

        let mut frame4 = Vec::new();
        write_eth_header(&mut frame4, [0xaa; 6], [0xbb; 6], 0, 0x0800);
        let total = (20 + 20 + payload_len) as u16;
        frame4.extend_from_slice(&[0x45, 0, (total >> 8) as u8, total as u8, 0, 1, 0x40, 0, 64, PROTO_TCP, 0, 0]);
        frame4.extend_from_slice(&server.octets());
        frame4.extend_from_slice(&pool.octets());
        let cs = checksum16(&frame4[14..34]);
        frame4[24..26].copy_from_slice(&cs.to_be_bytes());
        frame4.extend_from_slice(&443u16.to_be_bytes());
        frame4.extend_from_slice(&40001u16.to_be_bytes());
        frame4.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, 0x20, 0x00, 0, 0, 0, 0]);
        frame4.extend_from_slice(&vec![0x5au8; payload_len]);
        recompute_l4_checksum_ipv4(&mut frame4[14..], 20, PROTO_TCP, false).expect("v4 sum");
        for _ in 0..1000 {
            let _ = build_nat64_forwarded_frame(&frame4, nat64_reverse_meta(), &rdecision, Some(&info), false, &ForwardingState::default(), None);
        }
        let t0 = Instant::now();
        let mut sink = 0usize;
        for _ in 0..iters {
            let out = build_nat64_forwarded_frame(&frame4, nat64_reverse_meta(), &rdecision, Some(&info), false, &ForwardingState::default(), None).expect("rbuild");
            sink = sink.wrapping_add(out.len());
            std::hint::black_box(&out);
            crate::afxdp::cos::redirect_pool::recycle(out);
        }
        eprintln!("15956-BENCH v4to6 payload={payload_len} frame={} ns/pkt={:.1} sink={sink}", frame4.len(), t0.elapsed().as_nanos() as f64 / iters as f64);
    }
}

// #15956 interleaved A/B (measurement, not a gate): same `_into` builder,
// same reused pooled buffer; the ONLY difference is how the build window
// is published — `resize(capacity, 0)` zero-fill (before) vs
// `extend_pooled_for_build` spare-capacity publish (after). Arms are
// interleaved per round so host drift hits both. Run with:
//   cargo test --release nat64_15956_resize_ab_bench -- --ignored --nocapture --test-threads=1
#[test]
#[ignore = "MEASUREMENT: resize vs spare-capacity A/B (#15956); prints numbers, asserts nothing"]
fn nat64_15956_resize_ab_bench() {
    use crate::afxdp::cos::redirect_pool;
    use std::time::Instant;
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    for payload_len in [64usize, 512, 1460] {
        let mut frame = Vec::new();
        write_eth_header(&mut frame, [0xaa; 6], [0xbb; 6], 0, 0x86dd);
        let plen = (20 + payload_len) as u16;
        frame.extend_from_slice(&[0x60, 0, 0, 0, (plen >> 8) as u8, plen as u8, PROTO_TCP, 64]);
        frame.extend_from_slice(&client.octets());
        frame.extend_from_slice(&synthetic.octets());
        frame.extend_from_slice(&12345u16.to_be_bytes());
        frame.extend_from_slice(&80u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0x00, 0, 0, 0, 0]);
        frame.extend_from_slice(&vec![0x5au8; payload_len]);
        recompute_l4_checksum_ipv6(&mut frame[14..], 40, PROTO_TCP).expect("v6 sum");
        let cap = frame.len() + 4;
        let run = |extend: bool, iters: u32| -> f64 {
            let t0 = Instant::now();
            let mut sink = 0usize;
            for _ in 0..iters {
                let mut out = redirect_pool::checkout_with_capacity(cap);
                if extend {
                    redirect_pool::extend_pooled_for_build(&mut out, cap);
                } else {
                    out.resize(cap, 0);
                }
                let w = crate::nat64::build_nat64_v6_to_v4_frame_into(&mut out, &frame, pool, server, [0x11; 6], [0x22; 6], 0, false).expect("into");
                sink = sink.wrapping_add(w);
                out.truncate(w);
                std::hint::black_box(&out);
                redirect_pool::recycle(out);
            }
            std::hint::black_box(sink);
            t0.elapsed().as_nanos() as f64 / iters as f64
        };
        // Warm both arms, then interleave ABBA rounds so host drift
        // (frequency scaling, noisy neighbours on this shared host) hits
        // both arms symmetrically; report trimmed medians.
        for _ in 0..2000 { run(false, 1); run(true, 1); }
        let mut a = Vec::new();
        let mut b = Vec::new();
        for _ in 0..9 {
            a.push(run(false, 20_000));
            b.push(run(true, 20_000));
            b.push(run(true, 20_000));
            a.push(run(false, 20_000));
        }
        a.sort_by(|x, y| x.partial_cmp(y).unwrap());
        b.sort_by(|x, y| x.partial_cmp(y).unwrap());
        eprintln!(
            "15956-AB payload={payload_len} frame={} resize_ns={:.1} extend_ns={:.1} delta_ns={:.1} a={:?} b={:?}",
            frame.len(), a[a.len()/2], b[b.len()/2], a[a.len()/2]-b[b.len()/2],
            a.iter().map(|v| format!("{v:.0}")).collect::<Vec<_>>(),
            b.iter().map(|v| format!("{v:.0}")).collect::<Vec<_>>()
        );
    }
}

// #15956 fix (triple review): cold + growth checkout cells. A cold
// checkout's spare capacity was never written by anyone; publishing it
// with set_len without the checkout-time delta zero-fill would expose
// uninitialized bytes. These cells pin: (a) cold build (empty pool)
// produces correct output; (b) a pre-sized DIRTY pooled buffer (0xEE,
// simulating allocator memory that happens to contain a pattern) is
// treated as initialized extent = its published length only — the delta
// past it is zero-filled at checkout, proven by the growth counter and
// by output equality; (c) a second, larger build on the same buffer
// pays exactly one more delta zero-fill, and a same-size rebuild pays
// none (amortized, not per-packet whole-window).
#[test]
fn nat64_15956_cold_and_growth_checkouts_stay_initialized() {
    use crate::afxdp::cos::redirect_pool;
    redirect_pool::clear_for_test();
    assert_eq!(redirect_pool::growth_zerofills_for_test(), 0);

    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::0808:0808".parse().unwrap();
    let pool_ip = Ipv4Addr::new(203, 0, 113, 1);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let frame = build_ipv6_tcp_syn_with_mss(client, synthetic, 5000, 443, 1460);
    let decision = icmp_test_decision(Nat64State::forward_decision(pool_ip, server, 40001));

    // (a) Cold: empty pool -> fresh allocation. Exactly one delta
    // zero-fill (the whole window), correct output.
    let cold = build_nat64_forwarded_frame(
        &frame, nat64_forward_meta(), &decision, None, false, &ForwardingState::default(), None)
    .expect("cold build");
    assert_eq!(redirect_pool::growth_zerofills_for_test(), 1, "cold checkout pays one full delta");
    let cold_bytes = cold.clone();
    redirect_pool::recycle(cold);

    // Warm same-size rebuild: recycle restored the extent to the
    // filled window (max with published length), so no re-fill.
    let warm = build_nat64_forwarded_frame(
        &frame, nat64_forward_meta(), &decision, None, false, &ForwardingState::default(), None)
    .expect("warm build");
    assert_eq!(redirect_pool::growth_zerofills_for_test(), 1, "same-size rebuild pays NO re-fill: recycle restored max(extent, published) = the filled window");
    assert_eq!(warm[34..], cold_bytes[34..], "cold and warm builds agree past the frag-ID header");
    redirect_pool::recycle(warm);

    // (b) Growth with a dirty pre-sized buffer: recycle a 0xEE buffer
    // whose published length (10) is far below the build capacity. The
    // delta past 10 must be zero-filled at checkout (counter -> 2),
    // and the build must equal the cold build past the frag-ID header.
    redirect_pool::clear_for_test();
    let dirty = vec![0xEEu8; 10];
    redirect_pool::recycle_vec(dirty);
    let grown = build_nat64_forwarded_frame(
        &frame, nat64_forward_meta(), &decision, None, false, &ForwardingState::default(), None)
    .expect("growth build over dirty buffer");
    assert_eq!(redirect_pool::growth_zerofills_for_test(), 1, "growth checkout pays one delta");
    assert!(!grown.contains(&0xEE), "growth build leaked dirty spare bytes");
    assert_eq!(grown[34..], cold_bytes[34..], "growth build matches cold build past frag-ID header");
}

// #15956 fix (triple review): reverse-UDP failure-path read cell.
// The v4->v6 translator's checksum phase reads the UDP checksum field
// at `dst[l4_off+6..l4_off+8]`. That field is INSIDE the written prefix
// (verbatim L4 copy at 3598 precedes it), so the read is bounded by
// `written` — this cell proves it stays so under a poisoned dst: a
// truncated reverse UDP packet (L4 shorter than 8 bytes) must fail
// closed (None) rather than consult poison past the copied bytes, and
// a well-formed zero-checksum reverse UDP datagram must generate a
// valid checksum identical to the zero-filled build.
#[test]
fn nat64_15956_reverse_udp_checksum_read_bounded_by_written() {
    let snat = Ipv4Addr::new(198, 51, 100, 1);
    let dst4 = Ipv4Addr::new(198, 51, 100, 50);
    let src6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let dst6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let build_v4_udp = |udp_payload: &[u8], csum_zero: bool| -> Vec<u8> {
        let udp_len = 8 + udp_payload.len();
        let total = 20 + udp_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_UDP;
        pkt[12..16].copy_from_slice(&dst4.octets());
        pkt[16..20].copy_from_slice(&snat.octets());
        let s = checksum16(&pkt[..20]);
        pkt[10..12].copy_from_slice(&s.to_be_bytes());
        pkt[20..22].copy_from_slice(&53u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&12345u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..28 + udp_payload.len()].copy_from_slice(udp_payload);
        if !csum_zero {
            let sum = checksum16_ipv4(dst4, snat, PROTO_UDP, &pkt[20..]);
            pkt[26..28].copy_from_slice(&sum.to_be_bytes());
        }
        let mut frame = vec![0xaau8; 12];
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&pkt);
        frame
    };

    // Well-formed zero-checksum UDP: translator must generate a valid
    // v6 checksum; poisoned dst must match the allocating reference.
    let frame = build_v4_udp(b"dns-answer", true);
    let want = crate::nat64::build_nat64_v4_to_v6_frame(&frame, src6, dst6, [0x11; 6], [0x22; 6], 0)
        .expect("ref zero-csum udp");
    assert_ne!(&want[14 + 40 + 6..14 + 40 + 8], &[0, 0], "generated UDP checksum must be non-zero");
    let mut dst = vec![0xEEu8; frame.len() + crate::nat64::NAT64_V4_TO_V6_MAX_FRAME_DELTA];
    let n = crate::nat64::build_nat64_v4_to_v6_frame_into(&mut dst, &frame, src6, dst6, [0x11; 6], [0x22; 6], 0)
        .expect("into zero-csum udp");
    assert_eq!(&dst[..n], &want[..], "zero-csum reverse UDP diverged under poison");
    let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&dst[14 + 8..14 + 24]).unwrap());
    let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&dst[14 + 24..14 + 40]).unwrap());
    assert_eq!(checksum16_ipv6(s6, d6, PROTO_UDP, &dst[14 + 40..n]), 0, "generated checksum verifies");

    // Truncated UDP: the frame RETAINS bytes past the declared L4
    // (a 6-byte payload follows in the slice), but the IPv4 total
    // length declares only 4 L4 bytes — ports only, no checksum
    // field inside the copied prefix. The bounded read
    // (`dst[..l4_written]`) finds no field, takes the full recompute,
    // and the recompute fails closed on the 4-byte L4. Were the read
    // NOT bounded by written, it would consult the retained payload
    // bytes at l4_off+6 (here non-zero 'dn' of the DNS answer) as a
    // checksum baseline and could succeed incrementally.
    let mut short = build_v4_udp(b"dns-answer", false);
    short[14 + 2..14 + 4].copy_from_slice(&24u16.to_be_bytes());
    let s = checksum16(&short[14..34]);
    short[14 + 10..14 + 12].copy_from_slice(&s.to_be_bytes());
    let mut dst = vec![0xEEu8; short.len() + crate::nat64::NAT64_V4_TO_V6_MAX_FRAME_DELTA];
    assert!(
        crate::nat64::build_nat64_v4_to_v6_frame_into(&mut dst, &short, src6, dst6, [0x11; 6], [0x22; 6], 0).is_none(),
        "truncated reverse UDP must fail closed via the bounded read, not read past written"
    );
    // Direct translator cell: same packet at the L3 _into level.
    let short_l3 = &short[14..];
    let mut l3dst = vec![0xEEu8; short_l3.len() + crate::nat64::NAT64_V4_TO_V6_MAX_L3_DELTA];
    assert!(
        crate::nat64::write_v4_to_v6_into(&mut l3dst, short_l3, src6, dst6).is_none(),
        "truncated reverse UDP L3 translate must fail closed"
    );
}


// #15956 fold (Opus3/Codex3): cross-thread extent migration. The extent
// now lives IN the PooledBuffer wrapper, so checkout -> move to another
// thread -> recycle there must preserve it (the owner thread's pool
// gains the buffer with its full filled window, and its next same-size
// checkout pays no delta fill). With the deleted ptr-keyed TLS map this
// cell failed: the extent stayed on the source thread.
#[test]
fn nat64_15956_extent_migrates_with_buffer_across_threads() {
    use crate::afxdp::cos::redirect_pool;
    redirect_pool::clear_for_test();
    // Build into a checked-out wrapper on THIS thread, publish at
    // capacity via extend, truncate to a shorter written length.
    let cap = 128usize;
    let mut w = redirect_pool::checkout_with_capacity(cap);
    redirect_pool::extend_pooled_for_build(&mut w, cap);
    w.buf[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    w.buf.truncate(8);
    assert_eq!(redirect_pool::growth_zerofills_for_test(), 1, "cold fill once");
    // Move the WRAPPER to another thread and recycle it there.
    let handle = std::thread::spawn(move || {
        redirect_pool::recycle(w);
        // The owner thread's pool now holds the buffer WITH extent=cap:
        // its same-size checkout pays no new delta fill.
        let mut w2 = redirect_pool::checkout_with_capacity(cap);
        let fills_after = redirect_pool::growth_zerofills_for_test();
        redirect_pool::extend_pooled_for_build(&mut w2, cap);
        (fills_after, w2.initialized(), w2.len())
    });
    let (fills, init, len) = handle.join().expect("owner thread");
    assert_eq!(fills, 0, "owner-thread pool started empty: no counter on that thread");
    assert_eq!(init, cap, "extent migrated with the wrapper across threads");
    assert_eq!(len, cap, "extended on owner thread without re-fill");
    let _ = fills;
}

/// #15948 (H33-03): NAT64 builders must clamp TCP MSS to the configured
/// all-tcp ceiling in both directions. A v6 SYN with MSS 1440 under
/// all-tcp 1300 must emerge as a v4 SYN with MSS 1300; the v4 SYN-ACK
/// reply path (MSS 1460) must emerge as v6 with MSS 1300.
#[test]
fn nat64_mss_clamped_both_directions_15948() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let forwarding = ForwardingState {
        tcp_mss_all_tcp: 1300,
        ..ForwardingState::default()
    };
    // Forward: v6 SYN (MSS 1440) -> v4.
    let syn = build_ipv6_tcp_syn_with_mss(client, synthetic, 40000, 443, 1440);
    let fwd_nat = Nat64State::forward_decision(pool, server, 40001);
    let built = build_nat64_forwarded_frame(
        &syn,
        nat64_forward_meta(),
        &icmp_test_decision(fwd_nat),
        None,
        false,
        &forwarding, None)
    .expect("NAT64 forward SYN must build");
    assert_eq!(built_ipv4_mss(&built), 1300, "forward NAT64 SYN MSS must clamp 1440 -> 1300");
    assert!(tcp_checksum_ok_ipv4(&built[14..]), "clamped forward checksum valid");
    // Reverse: v4 SYN-ACK (MSS 1460) -> v6.
    let mut synack = build_ipv4_tcp_syn_with_mss(server, pool, 443, 40001, 1460);
    // build_ipv4_tcp_syn_with_mss emits SYN only; add ACK bit for realism.
    synack[14 + 20 + 13] = crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK;
    let rev_nat = fwd_nat.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 40000, 443);
    let info = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    let rbuilt = build_nat64_forwarded_frame(
        &synack,
        nat64_reverse_meta(),
        &icmp_test_decision(rev_nat),
        Some(&info),
        false,
        &forwarding, None)
    .expect("NAT64 reverse SYN-ACK must build");
    assert_eq!(built_ipv6_mss(&rbuilt), 1300, "reverse NAT64 SYN-ACK MSS must clamp 1460 -> 1300");
}

/// #16511: the NAT64 tunnel-egress MSS clamp must use the EMITTED
/// (translated) family, not the ingress family. `gre_forwarding_8896`
/// is a native GRE endpoint with an IPv4 outer and a 1500-byte transport,
/// so the inner budget is 1500 - 20 (outer v4) - 4 (GRE) = 1476.
///   * reverse v4->v6 (emitted v6): 1476 - 40 - 20 = 1416
///   * forward v6->v4 (emitted v4): 1476 - 20 - 20 = 1436
/// Pre-fix the reverse arm keyed on the ingress AF_INET and emitted
/// 1436 into the IPv6 inner (20 bytes too high); the forward arm was
/// 20 bytes low (safe direction). Both arms go through the real
/// builder so a fix narrowed to one direction reds.
#[test]
fn nat64_gre_mss_uses_translated_family_16511() {
    let client: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let synthetic: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let pool = Ipv4Addr::new(203, 0, 113, 1);
    let tunnel_id = 1u16;
    let fwd = gre_forwarding_8896(tunnel_id);

    // GRE-encapsulated frames are outer(eth 14 + IPv4 20 + GRE 4) +
    // inner; read the MSS out of the encapsulated inner TCP header.
    fn gre_inner_mss(frame: &[u8], inner_is_v6: bool) -> u16 {
        assert_eq!(&frame[12..14], &0x0800u16.to_be_bytes(), "GRE outer must be IPv4");
        assert_eq!(frame[23], 47, "GRE outer protocol must be 47");
        let inner_l3 = 14 + 20 + 4;
        let (ip_len, version) = if inner_is_v6 { (40usize, 6u8) } else { (20usize, 4u8) };
        assert_eq!(frame[inner_l3] >> 4, version, "inner family mismatch");
        let mss_off = inner_l3 + ip_len + 22;
        u16::from_be_bytes([frame[mss_off], frame[mss_off + 1]])
    }

    // Forward: v6 SYN (MSS 1460) -> v4 inner, encapsulated.
    let syn = build_ipv6_tcp_syn_with_mss(client, synthetic, 40000, 443, 1460);
    let fwd_nat = Nat64State::forward_decision(pool, server, 40001);
    let mut fwd_decision = icmp_test_decision(fwd_nat.clone());
    fwd_decision.resolution.tunnel_endpoint_id = tunnel_id;
    let fbuilt = build_nat64_forwarded_frame(
        &syn,
        nat64_forward_meta(),
        &fwd_decision,
        None,
        false,
        &fwd, None)
    .expect("NAT64 forward SYN through GRE must build");
    assert_eq!(
        gre_inner_mss(&fbuilt, false),
        1436,
        "#16511: forward v6->v4 GRE inner MSS must use the emitted v4 budget 1436"
    );

    // Reverse: v4 SYN-ACK (MSS 1460) -> v6 inner, encapsulated.
    let mut synack = build_ipv4_tcp_syn_with_mss(server, pool, 443, 40001, 1460);
    synack[14 + 20 + 13] = crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK;
    let rev_nat = fwd_nat.reverse(IpAddr::V6(client), IpAddr::V6(synthetic), 40000, 443);
    let info = Nat64ReverseInfo { orig_src_v6: client, orig_dst_v6: synthetic };
    let mut rev_decision = icmp_test_decision(rev_nat);
    rev_decision.resolution.tunnel_endpoint_id = tunnel_id;
    let rbuilt = build_nat64_forwarded_frame(
        &synack,
        nat64_reverse_meta(),
        &rev_decision,
        Some(&info),
        false,
        &fwd, None)
    .expect("NAT64 reverse SYN-ACK through GRE must build");
    // The encapsulated inner is IPv6: bytes 14+20+4 .. carry a 0x86dd
    // GRE payload type, and the inner header version is 6.
    assert_eq!(
        u16::from_be_bytes([rbuilt[14 + 20 + 2], rbuilt[14 + 20 + 3]]),
        0x86dd,
        "#16511: GRE payload type must announce the IPv6 inner"
    );
    assert_eq!(
        gre_inner_mss(&rbuilt, true),
        1416,
        "#16511: reverse v4->v6 GRE inner MSS must use the emitted v6 budget 1416,          not the ingress-v4 budget 1436"
    );
}

/// #16511 (WG twin): the same family choice through `tunnel_tcp_mss`'s
/// WireGuard arm. The WG engine cannot be built from the plaintext
/// `gre_forwarding_8896` fixture (no established session / AllowedIPs
/// coverage for the translated destinations), so this cell pins the
/// selection layer the builder now feeds: with the endpoint flipped
/// to wireguard, `select_tcp_mss` on the translated (v6) meta must
/// yield the v6-inner WG value, and the ingress (v4) meta the v4 one.
/// Outer is IPv4, transport MTU 1500, so:
///   * v6 inner: 1500 - 60 (WG v4 overhead) - 15 (pad) - 40 - 20 = 1365
///   * v4 inner: 1500 - 60 - 15 - 20 - 20 = 1385
#[test]
fn nat64_wg_mss_uses_translated_family_16511() {
    let tunnel_id = 1u16;
    let mut fwd = gre_forwarding_8896(tunnel_id);
    fwd.tunnel_endpoints.get_mut(&tunnel_id).expect("row").mode = "wireguard".into();
    fwd.tunnel_endpoints.get_mut(&tunnel_id).expect("row").kind = TunnelKind::WireGuard;

    let mut decision = icmp_test_decision(Nat64State::forward_decision(
        Ipv4Addr::new(203, 0, 113, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        40001,
    ));
    decision.resolution.tunnel_endpoint_id = tunnel_id;

    let mut v6_meta = nat64_forward_meta();
    // nat64_forward_meta is AF_INET6 ingress; the translated meta flips it.
    v6_meta.addr_family = libc::AF_INET6 as u8;
    let mut v4_meta = nat64_reverse_meta();
    v4_meta.addr_family = libc::AF_INET as u8;

    // Emitted families: forward emits v4, reverse emits v6.
    assert_eq!(
        crate::afxdp::forwarding::select_tcp_mss(&fwd, &decision, &ForwardPacketMeta::from(v4_meta)),
        1385,
        "#16511: WG MSS for an emitted IPv4 inner must be 1385"
    );
    assert_eq!(
        crate::afxdp::forwarding::select_tcp_mss(&fwd, &decision, &ForwardPacketMeta::from(v6_meta)),
        1365,
        "#16511: WG MSS for an emitted IPv6 inner must be 1365 (20 below the v4 value)"
    );
}

/// Helper for #19441 tests: build an untagged Ethernet + IPv4 ICMPv4 Time
/// Exceeded frame quoting an IPv4 UDP first fragment (`MF=1, offset=0`).
fn build_v4_icmp_error_quoting_first_frag_19441(
    router_v4: Ipv4Addr,
    pool_v4: Ipv4Addr,
    server_v4: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    frag_ident: u16,
) -> Vec<u8> {
    let mut quoted = vec![0u8; 28];
    quoted[0] = 0x45;
    quoted[2..4].copy_from_slice(&28u16.to_be_bytes());
    quoted[4..6].copy_from_slice(&frag_ident.to_be_bytes());
    quoted[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1, offset=0
    quoted[8] = 64;
    quoted[9] = PROTO_UDP;
    quoted[12..16].copy_from_slice(&pool_v4.octets());
    quoted[16..20].copy_from_slice(&server_v4.octets());
    let q_sum = checksum16(&quoted[..20]);
    quoted[10..12].copy_from_slice(&q_sum.to_be_bytes());
    quoted[20..22].copy_from_slice(&src_port.to_be_bytes());
    quoted[22..24].copy_from_slice(&dst_port.to_be_bytes());
    quoted[24..26].copy_from_slice(&8u16.to_be_bytes());
    quoted[26..28].copy_from_slice(&0x1122u16.to_be_bytes());

    let outer_l3_len = 20 + 8 + quoted.len();
    let mut frame = vec![0u8; 14 + outer_l3_len];
    frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(outer_l3_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0x0007u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_ICMP;
    ip[12..16].copy_from_slice(&router_v4.octets());
    ip[16..20].copy_from_slice(&pool_v4.octets());
    let ip_sum = checksum16(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    ip[20] = 11; // Time Exceeded
    ip[21] = 0;
    ip[28..].copy_from_slice(&quoted);
    let icmp_sum = checksum16(&ip[20..]);
    ip[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    frame
}

/// #19441 RED-on-revert test for `build_nat64_l3_packet_for_slow_path`
/// (`afxdp/frame/mod.rs:691`): an AF_INET ICMPv4 error quoting an `MF=1,
/// offset=0` first fragment expands by +48 L3 bytes; reverting line 691 back
/// to `+40` returns `None`.
#[test]
fn nat64_slow_path_v4_to_v6_icmp_error_quoted_first_frag_19441() {
    let router_v4 = Ipv4Addr::new(172, 16, 80, 1);
    let pool_v4 = Ipv4Addr::new(203, 0, 113, 1);
    let server_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let router_v6: Ipv6Addr = "64:ff9b::ac10:5001".parse().unwrap();
    let frag_ident = 0x4321u16;
    let src_port = 40001u16;
    let dst_port = 53u16;

    let frame = build_v4_icmp_error_quoting_first_frag_19441(
        router_v4, pool_v4, server_v4, src_port, dst_port, frag_ident,
    );
    let l3_len = frame.len() - 14;
    let mut meta = nat64_reverse_meta();
    meta.protocol = PROTO_ICMP;
    meta.pkt_len = frame.len() as u16;
    let decision = icmp_test_decision(NatDecision {
        nat64: true,
        ..NatDecision::default()
    });
    let info = Nat64ReverseInfo {
        orig_src_v6: client_v6,
        orig_dst_v6: router_v6,
    };

    let out = build_nat64_l3_packet_for_slow_path(&frame, meta, &decision, Some(&info), false)
        .expect("#19441: slow-path NAT64 v4->v6 builder must size for +48 quoted first frag");
    assert_eq!(out.len(), l3_len + 48, "L3 must expand by exactly +48 bytes");
    assert_eq!(out[0] >> 4, 6);
    assert_eq!(u16::from_be_bytes([out[4], out[5]]) as usize, out.len() - 40);
    assert_eq!(out[6], PROTO_ICMPV6);
    assert_eq!(out[7], 64, "slow-path handoff must preserve ingress TTL/Hop Limit");
    assert_eq!(&out[8..24], &router_v6.octets());
    assert_eq!(&out[24..40], &client_v6.octets());
    assert_eq!(out[40], 3, "ICMPv6 Time Exceeded");
    assert_eq!(out[41], 0);
    assert_eq!(
        checksum16_ipv6(router_v6, client_v6, PROTO_ICMPV6, &out[40..]),
        0,
        "outer ICMPv6 checksum must verify"
    );
    let emb = &out[48..];
    assert_eq!(emb[6], 44, "embedded IPv6 must carry Fragment Header");
    assert_eq!(emb[40], PROTO_UDP);
    assert_eq!(emb[41], 0);
    assert_eq!(u16::from_be_bytes([emb[42], emb[43]]), 0x0001);
    assert_eq!(
        u32::from_be_bytes([emb[44], emb[45], emb[46], emb[47]]),
        u32::from(frag_ident)
    );
    assert_eq!(u16::from_be_bytes([emb[48], emb[49]]), src_port);
    assert_eq!(u16::from_be_bytes([emb[50], emb[51]]), dst_port);
}

/// #19441 RED-on-revert test for `build_nat64_inner_frame`
/// (`afxdp/frame/mod.rs:851`): an untagged AF_INET ICMPv4 error quoting an
/// `MF=1, offset=0` first fragment needs +48 untagged and +52 with egress VLAN.
/// Reverting line 851 to `44` fails both arms; reverting it to `48` fails the
/// `tx_vlan_id = 80` arm.
#[test]
fn nat64_inner_frame_v4_to_v6_icmp_error_quoted_first_frag_vlan_19441() {
    let router_v4 = Ipv4Addr::new(172, 16, 80, 1);
    let pool_v4 = Ipv4Addr::new(203, 0, 113, 1);
    let server_v4 = Ipv4Addr::new(8, 8, 8, 8);
    let client_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let router_v6: Ipv6Addr = "64:ff9b::ac10:5001".parse().unwrap();
    let frag_ident = 0x5678u16;
    let src_port = 40001u16;
    let dst_port = 53u16;

    let frame = build_v4_icmp_error_quoting_first_frag_19441(
        router_v4, pool_v4, server_v4, src_port, dst_port, frag_ident,
    );
    let l3_len = frame.len() - 14;
    let mut meta = nat64_reverse_meta();
    meta.protocol = PROTO_ICMP;
    meta.pkt_len = frame.len() as u16;
    let info = Nat64ReverseInfo {
        orig_src_v6: client_v6,
        orig_dst_v6: router_v6,
    };

    for (tx_vlan_id, eth_len) in [(0u16, 14usize), (80u16, 18usize)] {
        let mut decision = icmp_test_decision(NatDecision {
            nat64: true,
            ..NatDecision::default()
        });
        decision.resolution.tx_vlan_id = tx_vlan_id;

        let out = build_nat64_forwarded_frame(
            &frame,
            meta,
            &decision,
            Some(&info),
            false,
            &ForwardingState::default(),
            None,
        )
        .expect("#19441: build_nat64_inner_frame must size for +48/+52 quoted first frag");
        assert_eq!(out.len(), eth_len + l3_len + 48);
        if tx_vlan_id > 0 {
            assert_eq!(&out[12..14], &0x8100u16.to_be_bytes());
            assert_eq!(&out[14..16], &tx_vlan_id.to_be_bytes());
            assert_eq!(&out[16..18], &0x86ddu16.to_be_bytes());
        } else {
            assert_eq!(&out[12..14], &0x86ddu16.to_be_bytes());
        }
        let v6 = &out[eth_len..];
        assert_eq!(v6[0] >> 4, 6);
        assert_eq!(u16::from_be_bytes([v6[4], v6[5]]) as usize, v6.len() - 40);
        assert_eq!(v6[6], PROTO_ICMPV6);
        assert_eq!(v6[7], 63);
        assert_eq!(&v6[8..24], &router_v6.octets());
        assert_eq!(&v6[24..40], &client_v6.octets());
        assert_eq!(v6[40], 3, "ICMPv6 Time Exceeded");
        assert_eq!(v6[41], 0);
        assert_eq!(
            checksum16_ipv6(router_v6, client_v6, PROTO_ICMPV6, &v6[40..]),
            0,
            "outer ICMPv6 checksum must verify"
        );
        let emb = &v6[48..];
        assert_eq!(emb[6], 44, "embedded IPv6 must carry Fragment Header");
        assert_eq!(emb[40], PROTO_UDP);
        assert_eq!(emb[41], 0);
        assert_eq!(u16::from_be_bytes([emb[42], emb[43]]), 0x0001);
        assert_eq!(
            u32::from_be_bytes([emb[44], emb[45], emb[46], emb[47]]),
            u32::from(frag_ident)
        );
        assert_eq!(u16::from_be_bytes([emb[48], emb[49]]), src_port);
        assert_eq!(u16::from_be_bytes([emb[50], emb[51]]), dst_port);
    }
}
