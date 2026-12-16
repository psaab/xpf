//! Regression tests for #20225 (QinQ TCP reject/SYN-cookie replies with l3=22
//! and 86B buffer) and #20443 (0/8 and 240/4 source refusal for ICMP & TCP RST).
#![allow(unused_imports)]

use super::super::tests_support::*;
use super::tests_support::*;
use super::*;
use crate::ip_proto::PROTO_TCP;
use std::net::{Ipv4Addr, Ipv6Addr};

fn build_qinq_tcp_syn_v4(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let base = build_txn_tcp_syn_frame_v4(
        src,
        dst,
        51234,
        443,
        0x02,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let mut out = Vec::with_capacity(base.len() + 8);
    out.extend_from_slice(&base[0..12]);
    // Outer S-TAG 0x88a8 VID 100 + Inner C-TAG 0x8100 VID 200 + 0x0800
    out.extend_from_slice(&[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]);
    out.extend_from_slice(&base[14..]);
    out
}

fn build_qinq_tcp_syn_v6(src: Ipv6Addr, dst: Ipv6Addr, flags: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + 40 + 20);
    out.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x80, 0x01]); // dst MAC
    out.extend_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC); // src MAC
    out.extend_from_slice(&[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd]);
    out.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&20u16.to_be_bytes());
    out.push(PROTO_TCP);
    out.push(64);
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&51234u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    out.extend_from_slice(&tcp);
    out
}

#[test]
fn qinq_tcp_reject_and_syn_cookie_replies_preserve_stacked_tags_20225() {
    assert_eq!(SYN_COOKIE_REPLY_MAX_FRAME_LEN, 86);

    // IPv4 QinQ reject RST, SYN-cookie SYN+ACK (with MSS), and ACK-RST.
    let v4_syn = build_qinq_tcp_syn_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(172, 16, 80, 200),
    );
    let rst_v4 = build_reject_rst_frame(&v4_syn).expect("QinQ IPv4 reject RST (#20225)");
    assert_eq!(
        &rst_v4[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]
    );
    assert_eq!(&rst_v4[0..6], &v4_syn[6..12]);
    assert_eq!(&rst_v4[6..12], &v4_syn[0..6]);
    assert_eq!(checksum16(&rst_v4[22..42]), 0);

    let mut buf = [0u8; SYN_COOKIE_REPLY_MAX_FRAME_LEN];
    let syn_ack_v4_len =
        build_syn_cookie_syn_ack_frame_into(&v4_syn, 0xdead_beef, 1460, &mut buf)
            .expect("QinQ IPv4 SYN-cookie SYN+ACK (#20225)");
    assert_eq!(
        &buf[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]
    );
    assert!(syn_ack_v4_len >= 60);

    // IPv6 QinQ reject RST, SYN-cookie SYN+ACK with MSS (full 86 bytes!), and ACK-RST.
    let src6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10);
    let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 20);
    let v6_syn = build_qinq_tcp_syn_v6(src6, dst6, 0x02);
    let rst_v6 = build_reject_rst_frame(&v6_syn).expect("QinQ IPv6 reject RST (#20225)");
    assert_eq!(
        &rst_v6[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd]
    );
    assert_eq!(rst_v6.len(), 22 + 40 + 20);

    let mut v6_buf = [0u8; SYN_COOKIE_REPLY_MAX_FRAME_LEN];
    let syn_ack_v6_len =
        build_syn_cookie_syn_ack_frame_into(&v6_syn, 0xfeed_face, 1440, &mut v6_buf)
            .expect("QinQ IPv6 SYN-cookie SYN+ACK with MSS must fit 86B (#20225)");
    assert_eq!(syn_ack_v6_len, 86);
    assert_eq!(
        &v6_buf[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd]
    );

    let v6_ack = build_qinq_tcp_syn_v6(src6, dst6, 0x10);
    let ack_rst_len = build_syn_cookie_ack_rst_frame_into(&v6_ack, &mut v6_buf)
        .expect("QinQ IPv6 cookie ACK-RST (#20225)");
    assert_eq!(ack_rst_len, 82);
    assert_eq!(
        &v6_buf[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd]
    );
}

#[test]
fn invalid_rfc1812_sources_refused_by_icmp_and_tcp_reply_builders_20443() {
    let dst = Ipv4Addr::new(172, 16, 80, 200);
    for forbidden_src in [
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(0, 1, 2, 3),
        Ipv4Addr::new(0, 255, 255, 254),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(240, 0, 0, 1),
        Ipv4Addr::new(250, 1, 1, 1),
        Ipv4Addr::new(255, 255, 255, 255),
    ] {
        let tcp_syn = build_txn_tcp_syn_frame_v4(
            forbidden_src,
            dst,
            40000,
            443,
            0x02,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        assert!(
            inspect::source_is_invalid_for_icmp_error(libc::AF_INET as u8, &tcp_syn[14..]),
            "ICMP gate must refuse RFC 1812 forbidden source {forbidden_src} (#20443)"
        );
        assert!(
            build_reject_rst_frame(&tcp_syn).is_none(),
            "TCP reject RST must refuse forbidden source {forbidden_src} (#20443)"
        );
        let mut buf = [0u8; SYN_COOKIE_REPLY_MAX_FRAME_LEN];
        assert!(
            build_syn_cookie_syn_ack_frame_into(&tcp_syn, 1, 1460, &mut buf).is_none(),
            "SYN-cookie SYN+ACK must refuse forbidden source {forbidden_src} (#20443)"
        );
    }

    // IPv6 forbidden sources (::, ::1, ff02::1) also refused by TCP reply builders.
    let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 20);
    for forbidden_v6 in [
        Ipv6Addr::UNSPECIFIED,
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
    ] {
        let syn6 = build_qinq_tcp_syn_v6(forbidden_v6, dst6, 0x02);
        assert!(
            build_reject_rst_frame(&syn6).is_none(),
            "TCP reject RST must refuse forbidden IPv6 source {forbidden_v6} (#20443)"
        );
    }

    // Control: valid unicast sources remain accepted by both ICMP gate and TCP RST.
    let valid_syn = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        dst,
        40000,
        443,
        0x02,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    assert!(!inspect::source_is_invalid_for_icmp_error(
        libc::AF_INET as u8,
        &valid_syn[14..]
    ));
    assert!(build_reject_rst_frame(&valid_syn).is_some());
}
