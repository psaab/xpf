//! Regression tests for #20097 (copy-path QinQ headroom) and #20098 (DSCP
//! rewrite refusing imposed MPLS / non-IP EtherTypes).
#![allow(unused_imports)]

use super::super::tests_support::*;
use super::tests_support::*;
use super::*;
use crate::afxdp::types::QinqEgressTag;
use crate::ip_proto::PROTO_TCP;
use std::net::{Ipv4Addr, Ipv6Addr};

fn qinq_copy_decision_20097(egress_ifindex: i32) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex,
            tx_ifindex: 11,
            tunnel_endpoint_id: 0,
            next_hop: None,
            neighbor_mac: Some([0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
            tx_vlan_id: 100,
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

#[test]
fn copy_builder_untagged_to_qinq_v4_and_v6_parity_20097() {
    let mut forwarding = ForwardingState::default();
    assert!(!forwarding.has_mpls, "MPLS must be disabled so mpls_extra == 0");
    let qinq_egress_ifx = 4100;
    forwarding.parity.qinq_egress.insert(
        qinq_egress_ifx,
        QinqEgressTag {
            outer_tpid: qinq::ETHERTYPE_8021AD,
            outer_vlan_id: 100,
            inner_vlan_id: 200,
        },
    );
    let decision = qinq_copy_decision_20097(qinq_egress_ifx);

    // Untagged (l3=14) IPv4 data-sized frame -> stacked QinQ (eth_len=22, +8B).
    let mut v4_frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(172, 16, 80, 200),
        44100,
        443,
        0x10,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    v4_frame.extend_from_slice(&[0x5au8; 64]);
    let ip_len = (v4_frame.len() - 14) as u16;
    v4_frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
    v4_frame[24..26].copy_from_slice(&[0, 0]);
    let v4_sum = checksum16(&v4_frame[14..34]);
    v4_frame[24..26].copy_from_slice(&v4_sum.to_be_bytes());
    let v4_meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: v4_frame.len() as u16,
        ..Default::default()
    };

    let (copy_v4, _) = build_forwarded_frame_from_frame(
        &v4_frame,
        v4_meta,
        &decision,
        &forwarding,
        false,
        None,
        None,
    )
    .expect("copy-path untagged->QinQ IPv4 build must succeed (#20097)");
    assert_eq!(
        &copy_v4.buf[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]
    );

    let mut direct_v4 = vec![0u8; 2048];
    let direct_len = build_forwarded_frame_into_from_frame(
        &mut direct_v4,
        &v4_frame,
        v4_meta.into(),
        &decision,
        &forwarding,
        false,
        None,
    )
    .expect("direct untagged->QinQ IPv4 build");
    assert_eq!(
        copy_v4.buf.as_slice(),
        &direct_v4[..direct_len],
        "copy and direct QinQ builders must emit identical bytes (#20097)"
    );

    // Untagged (l3=14) IPv6 data-sized frame -> stacked QinQ (eth_len=22, +8B).
    let mut v6_frame = Vec::with_capacity(14 + 40 + 20 + 32);
    v6_frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x80, 0x01]);
    v6_frame.extend_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC);
    v6_frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    v6_frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    v6_frame.extend_from_slice(&(52u16).to_be_bytes());
    v6_frame.push(PROTO_TCP);
    v6_frame.push(64);
    v6_frame.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).octets());
    v6_frame.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2).octets());
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&44200u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x10;
    v6_frame.extend_from_slice(&tcp);
    v6_frame.extend_from_slice(&[0xa5u8; 32]);
    let v6_meta = UserspaceDpMeta {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 54,
        pkt_len: v6_frame.len() as u16,
        ..Default::default()
    };

    let (copy_v6, _) = build_forwarded_frame_from_frame(
        &v6_frame,
        v6_meta,
        &decision,
        &forwarding,
        false,
        None,
        None,
    )
    .expect("copy-path untagged->QinQ IPv6 build must succeed (#20097)");
    assert_eq!(
        &copy_v6.buf[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd]
    );
    let mut direct_v6 = vec![0u8; 2048];
    let direct_v6_len = build_forwarded_frame_into_from_frame(
        &mut direct_v6,
        &v6_frame,
        v6_meta.into(),
        &decision,
        &forwarding,
        false,
        None,
    )
    .expect("direct untagged->QinQ IPv6 build");
    assert_eq!(copy_v6.buf.as_slice(), &direct_v6[..direct_v6_len]);
}

#[test]
fn dscp_rewrite_refuses_imposed_mpls_labels_and_keeps_qinq_ip_20098() {
    // Representative nibble-4 (0x41234) and nibble-6 (0x65432) top MPLS labels
    // over both 0x8847 (unicast) and 0x8848 (multicast), untagged and VLAN.
    for &(ethertype, top_label_word) in &[
        (0x8847u16, 0x4123_4140u32), // nibble 4, BoS=1, TTL=64
        (0x8847u16, 0x6543_2140u32), // nibble 6, BoS=1, TTL=64
        (0x8848u16, 0x4abc_d140u32), // multicast MPLS, nibble 4
    ] {
        for tagged in [false, true] {
            let mut frame = Vec::new();
            frame.extend_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
            frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]);
            if tagged {
                frame.extend_from_slice(&0x8100u16.to_be_bytes());
                frame.extend_from_slice(&100u16.to_be_bytes());
            }
            frame.extend_from_slice(&ethertype.to_be_bytes());
            frame.extend_from_slice(&top_label_word.to_be_bytes());
            // Inner IPv4 header + payload (44 bytes so both v4 and v6 len guards pass).
            let inner = super::tests_support::build_icmp_echo_frame_v4(
                Ipv4Addr::new(10, 0, 1, 1),
                Ipv4Addr::new(10, 0, 2, 2),
                64,
            );
            frame.extend_from_slice(&inner[14..]);
            frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44]);

            let before = frame.clone();
            assert_eq!(
                apply_dscp_rewrite_to_frame(&mut frame, 46),
                None,
                "MPLS ethertype {ethertype:#06x} tagged={tagged} must refuse DSCP rewrite (#20098)"
            );
            assert_eq!(
                frame, before,
                "MPLS label and inner bytes must remain byte-identical (#20098)"
            );
        }
    }

    // Control: QinQ-encapsulated IPv4 frame (l3=22) MUST still accept DSCP rewrite.
    let inner = super::tests_support::build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 1, 1),
        Ipv4Addr::new(10, 0, 2, 2),
        64,
    );
    let mut qinq_v4 = Vec::with_capacity(22 + inner.len() - 14);
    qinq_v4.extend_from_slice(&inner[0..12]);
    qinq_v4.extend_from_slice(&[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]);
    qinq_v4.extend_from_slice(&inner[14..]);
    assert_eq!(apply_dscp_rewrite_to_frame(&mut qinq_v4, 46), Some(()));
    assert_eq!(qinq_v4[23] >> 2, 46);
    assert_eq!(checksum16(&qinq_v4[22..42]), 0);
}
