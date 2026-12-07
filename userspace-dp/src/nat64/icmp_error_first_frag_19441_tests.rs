//! #19441: regression tests for NAT64 v4->v6 ICMP error translation quoting an
//! IPv4 first fragment (`MF=1, offset=0`).
//!
//! Translating an ICMPv4 error whose quoted IPv4 packet has `MF=1, offset=0`
//! expands L3 by +48 bytes (+20B outer IPv4->IPv6, +20B embedded IPv4->IPv6,
//! +8B embedded IPv6 Fragment Header) and an Ethernet frame by up to +52 bytes
//! when adding an 802.1Q VLAN tag. Pre-fix builders capped output capacity at
//! +40/+44 and unconditionally dropped every such error.

use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10);
const ROUTER_V6: Ipv6Addr = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0xac10, 0x5001);
const SERVER_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 50);
const POOL_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 200);
const ROUTER_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 1);

const XLATED_SRC_PORT: u16 = 40123;
const ORIG_CLIENT_PORT: u16 = 51234;
const SERVER_DST_PORT: u16 = 443;
const FRAG_IDENT: u16 = 0x4321;

/// Build a quoted IPv4 packet with the requested L4 protocol, fragmentation
/// flags (`more` = MF bit, `offset_units` = 0), IPv4 ID, and L4 payload bytes.
fn build_quoted_v4(
    proto: u8,
    ident: u16,
    more: bool,
    src_port: u16,
    dst_port: u16,
    extra_payload_len: usize,
) -> Vec<u8> {
    let l4_len = 8 + extra_payload_len;
    let total_len = 20 + l4_len;
    let mut q = vec![0u8; total_len];
    q[0] = 0x45;
    q[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    q[4..6].copy_from_slice(&ident.to_be_bytes());
    let frag_word: u16 = if more { 0x2000 } else { 0x4000 };
    q[6..8].copy_from_slice(&frag_word.to_be_bytes());
    q[8] = 64;
    q[9] = proto;
    q[12..16].copy_from_slice(&POOL_V4.octets());
    q[16..20].copy_from_slice(&SERVER_V4.octets());
    let hdr_sum = checksum16(&q[..20]);
    q[10..12].copy_from_slice(&hdr_sum.to_be_bytes());

    // Leading 8 bytes of L4 header (RFC 792 minimum quote): ports + header/payload.
    q[20..22].copy_from_slice(&src_port.to_be_bytes());
    q[22..24].copy_from_slice(&dst_port.to_be_bytes());
    if proto == PROTO_UDP {
        q[24..26].copy_from_slice(&(l4_len as u16).to_be_bytes());
        q[26..28].copy_from_slice(&0x1122u16.to_be_bytes());
    } else {
        // TCP sequence number in bytes 4..8 of the 8-byte RFC 792 prefix.
        q[24..28].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    }
    for (idx, b) in q[28..].iter_mut().enumerate() {
        *b = (idx & 0xff) as u8;
    }
    q
}

/// Wrap `quoted_v4` inside an outer IPv4 + ICMPv4 Time Exceeded (type 11, code 0)
/// packet (L3 only).
fn build_icmpv4_error_l3(quoted_v4: &[u8]) -> Vec<u8> {
    let total_len = 20 + 8 + quoted_v4.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x0007u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_ICMP;
    pkt[12..16].copy_from_slice(&ROUTER_V4.octets());
    pkt[16..20].copy_from_slice(&POOL_V4.octets());
    let ip_sum = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    pkt[20] = ICMP_TIME_EXCEEDED;
    pkt[21] = 0;
    pkt[28..].copy_from_slice(quoted_v4);
    let icmp_sum = checksum16(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    pkt
}

/// Wrap an IPv4 L3 packet in an untagged 14-byte Ethernet frame.
fn wrap_untagged_eth_v4(l3_pkt: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + l3_pkt.len());
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(l3_pkt);
    frame
}

fn verify_outer_icmpv6_packet(
    v6: &[u8],
    expected_proto: u8,
    expect_frag_hdr: bool,
    expected_src_port: u16,
    expected_dst_port: u16,
    expected_ident: u16,
    expected_embedded_payload_len: usize,
    expected_l4_tail4: [u8; 4],
    label: &str,
) {
    assert!(v6.len() >= 40 + 8 + 40, "{label}: translated IPv6 too short");
    assert_eq!(v6[0] >> 4, 6, "{label}: outer version must be IPv6");
    let payload_len = u16::from_be_bytes([v6[4], v6[5]]) as usize;
    assert_eq!(
        40 + payload_len,
        v6.len(),
        "{label}: outer IPv6 Payload Length must match emitted bytes"
    );
    assert_eq!(v6[6], PROTO_ICMPV6, "{label}: outer Next Header must be ICMPv6");
    assert_eq!(v6[7], 63, "{label}: outer Hop Limit decremented");
    assert_eq!(&v6[8..24], &ROUTER_V6.octets(), "{label}: outer src v6");
    assert_eq!(&v6[24..40], &CLIENT_V6.octets(), "{label}: outer dst v6");

    let icmp6 = &v6[40..];
    assert_eq!(icmp6[0], ICMPV6_TIME_EXCEEDED, "{label}: ICMPv6 Time Exceeded");
    assert_eq!(icmp6[1], 0, "{label}: ICMPv6 code 0");
    assert_eq!(
        checksum16_ipv6_pseudo(ROUTER_V6, CLIENT_V6, PROTO_ICMPV6, icmp6),
        0,
        "{label}: outer ICMPv6 checksum must verify"
    );

    let emb = &icmp6[8..];
    assert_eq!(emb[0] >> 4, 6, "{label}: embedded version must be IPv6");
    assert_eq!(
        u16::from_be_bytes([emb[4], emb[5]]) as usize,
        expected_embedded_payload_len,
        "{label}: embedded IPv6 Payload Length"
    );
    assert_eq!(&emb[8..24], &CLIENT_V6.octets(), "{label}: embedded src v6");
    assert_eq!(
        &emb[24..36],
        &ROUTER_V6.octets()[..12],
        "{label}: embedded dst v6 high 96 bits must carry NAT64 prefix"
    );
    assert_eq!(
        &emb[36..40],
        &SERVER_V4.octets(),
        "{label}: embedded dst v6 low 32 bits must carry server v4"
    );

    let l4_off = if expect_frag_hdr {
        assert_eq!(emb[6], 44, "{label}: embedded Next Header must be Fragment (44)");
        assert_eq!(emb[40], expected_proto, "{label}: Frag Header Next Header");
        assert_eq!(emb[41], 0, "{label}: Frag Header reserved byte");
        let frag_word = u16::from_be_bytes([emb[42], emb[43]]);
        assert_eq!(
            frag_word, 0x0001,
            "{label}: Frag Header offset=0, Res=0, M=1 (exact 0x0001)"
        );
        assert_eq!(
            u32::from_be_bytes([emb[44], emb[45], emb[46], emb[47]]),
            u32::from(expected_ident),
            "{label}: Frag Header ID must zero-extend IPv4 ID"
        );
        48
    } else {
        assert_eq!(
            emb[6], expected_proto,
            "{label}: unfragmented quote must chain protocol directly"
        );
        40
    };

    assert!(
        emb.len() >= l4_off + 8,
        "{label}: RFC 792 8-byte L4 header must not be truncated (got {} bytes after L3)",
        emb.len().saturating_sub(l4_off)
    );
    assert_eq!(
        u16::from_be_bytes([emb[l4_off], emb[l4_off + 1]]),
        expected_src_port,
        "{label}: quoted L4 source port"
    );
    assert_eq!(
        u16::from_be_bytes([emb[l4_off + 2], emb[l4_off + 3]]),
        expected_dst_port,
        "{label}: quoted L4 destination port"
    );
    assert_eq!(
        &emb[l4_off + 4..l4_off + 8],
        &expected_l4_tail4,
        "{label}: RFC 792 bytes 4..8 of quoted L4 header must stay intact"
    );
}

#[test]
fn nat64_v4_to_v6_icmp_error_quoted_first_frag_udp_and_tcp_19441() {
    for (proto, name, extra_l4) in [
        (PROTO_UDP, "udp-rfc792-8b", 0usize),
        (PROTO_TCP, "tcp-rfc792-8b", 0usize),
        (PROTO_TCP, "tcp-full-20b", 12usize),
    ] {
        let quoted = build_quoted_v4(
            proto,
            FRAG_IDENT,
            true,
            XLATED_SRC_PORT,
            SERVER_DST_PORT,
            extra_l4,
        );
        let l4_len = 8 + extra_l4;
        let expected_emb_pl = l4_len + NAT64_FRAGMENT_HEADER_LEN as usize;
        let expected_l4_tail4: [u8; 4] = quoted[24..28].try_into().unwrap();
        let l3_pkt = build_icmpv4_error_l3(&quoted);
        let eth_frame = wrap_untagged_eth_v4(&l3_pkt);
        let expected_v6_len = l3_pkt.len() + NAT64_V4_TO_V6_MAX_L3_DELTA;

        // 1. Direct L3 entry (`write_v4_to_v6_icmp_error_into`) sized at exact +48.
        let mut l3_dst = vec![0xEEu8; l3_pkt.len() + NAT64_V4_TO_V6_MAX_L3_DELTA];
        let l3_written = write_v4_to_v6_icmp_error_into(
            &mut l3_dst,
            &l3_pkt,
            ROUTER_V6,
            CLIENT_V6,
            Some(ORIG_CLIENT_PORT),
        )
        .expect("write_v4_to_v6_icmp_error_into must accept MF=1 first-frag quote");
        assert_eq!(l3_written, expected_v6_len);
        verify_outer_icmpv6_packet(
            &l3_dst[..l3_written],
            proto,
            true,
            ORIG_CLIENT_PORT,
            SERVER_DST_PORT,
            FRAG_IDENT,
            expected_emb_pl,
            expected_l4_tail4,
            &format!("{name}/write_into"),
        );

        // 2. Allocating test wrapper `translate_v4_to_v6` (previously capped at +40).
        let translated = translate_v4_to_v6(&l3_pkt, ROUTER_V6, CLIENT_V6)
            .expect("translate_v4_to_v6 must accept MF=1 first-frag quote");
        assert_eq!(translated.len(), expected_v6_len);
        verify_outer_icmpv6_packet(
            &translated,
            proto,
            true,
            XLATED_SRC_PORT,
            SERVER_DST_PORT,
            FRAG_IDENT,
            expected_emb_pl,
            expected_l4_tail4,
            &format!("{name}/translate_v4_to_v6"),
        );

        // 3. `build_nat64_v4_to_v6_icmp_error_frame{,_into}` untagged -> untagged (+48 / +52)
        //    and untagged -> VLAN (+52 exact), plus allocating wrapper byte-identity.
        for (vlan_id, eth_len, cap_delta) in [
            (0u16, 14usize, NAT64_V4_TO_V6_MAX_L3_DELTA),
            (0u16, 14usize, NAT64_V4_TO_V6_MAX_FRAME_DELTA),
            (80u16, 18usize, NAT64_V4_TO_V6_MAX_FRAME_DELTA),
        ] {
            let mut frame_dst = vec![0xEEu8; eth_frame.len() + cap_delta];
            let written = build_nat64_v4_to_v6_icmp_error_frame_into(
                &mut frame_dst,
                &eth_frame,
                ROUTER_V6,
                CLIENT_V6,
                Some(ORIG_CLIENT_PORT),
                [0x11; 6],
                [0x22; 6],
                vlan_id,
            )
            .expect("build_nat64_v4_to_v6_icmp_error_frame_into must accept MF=1 first-frag quote");
            assert_eq!(written, eth_len + expected_v6_len);
            let alloc_icmp = build_nat64_v4_to_v6_icmp_error_frame(
                &eth_frame,
                ROUTER_V6,
                CLIENT_V6,
                Some(ORIG_CLIENT_PORT),
                [0x11; 6],
                [0x22; 6],
                vlan_id,
            )
            .expect("build_nat64_v4_to_v6_icmp_error_frame must accept MF=1 first-frag quote");
            assert_eq!(
                &frame_dst[..written],
                &alloc_icmp[..],
                "{name}/vlan={vlan_id}: allocating icmp_error frame wrapper must match _into"
            );
            if vlan_id > 0 {
                assert_eq!(&frame_dst[12..14], &0x8100u16.to_be_bytes());
                assert_eq!(&frame_dst[14..16], &vlan_id.to_be_bytes());
                assert_eq!(&frame_dst[16..18], &0x86ddu16.to_be_bytes());
            } else {
                assert_eq!(&frame_dst[12..14], &0x86ddu16.to_be_bytes());
            }
            verify_outer_icmpv6_packet(
                &frame_dst[eth_len..written],
                proto,
                true,
                ORIG_CLIENT_PORT,
                SERVER_DST_PORT,
                FRAG_IDENT,
                expected_emb_pl,
                expected_l4_tail4,
                &format!("{name}/icmp_error_frame_into/vlan={vlan_id}/delta={cap_delta}"),
            );

            // Also verify the generic frame builder (`build_nat64_v4_to_v6_frame{,_into}`).
            let mut generic_dst = vec![0xEEu8; eth_frame.len() + cap_delta];
            let generic_written = build_nat64_v4_to_v6_frame_into(
                &mut generic_dst,
                &eth_frame,
                ROUTER_V6,
                CLIENT_V6,
                [0x11; 6],
                [0x22; 6],
                vlan_id,
            )
            .expect("build_nat64_v4_to_v6_frame_into must accept MF=1 first-frag quote");
            assert_eq!(generic_written, eth_len + expected_v6_len);
            let alloc_generic = build_nat64_v4_to_v6_frame(
                &eth_frame,
                ROUTER_V6,
                CLIENT_V6,
                [0x11; 6],
                [0x22; 6],
                vlan_id,
            )
            .expect("build_nat64_v4_to_v6_frame must accept MF=1 first-frag quote");
            assert_eq!(
                &generic_dst[..generic_written],
                &alloc_generic[..],
                "{name}/vlan={vlan_id}: allocating generic frame wrapper must match _into"
            );
            verify_outer_icmpv6_packet(
                &generic_dst[eth_len..generic_written],
                proto,
                true,
                XLATED_SRC_PORT,
                SERVER_DST_PORT,
                FRAG_IDENT,
                expected_emb_pl,
                expected_l4_tail4,
                &format!("{name}/generic_frame_into/vlan={vlan_id}/delta={cap_delta}"),
            );
        }
    }

    // RFC 792 truncated 28B first-fragment quote advertising an original 1500B
    // IPv4 datagram: emitted L3 is still 104B (+48), while embedded IPv6
    // Payload Length preserves `1500 - 20 + 8 = 1488` (RFC 7915 §4.2 / #10432).
    let mut trunc_q = build_quoted_v4(
        PROTO_UDP,
        FRAG_IDENT,
        true,
        XLATED_SRC_PORT,
        SERVER_DST_PORT,
        0,
    );
    trunc_q[2..4].copy_from_slice(&1500u16.to_be_bytes());
    trunc_q[10..12].copy_from_slice(&[0, 0]);
    let q_sum = checksum16(&trunc_q[..20]);
    trunc_q[10..12].copy_from_slice(&q_sum.to_be_bytes());
    let trunc_l4_tail4: [u8; 4] = trunc_q[24..28].try_into().unwrap();
    let trunc_l3 = build_icmpv4_error_l3(&trunc_q);
    let mut trunc_dst = vec![0xEEu8; trunc_l3.len() + NAT64_V4_TO_V6_MAX_L3_DELTA];
    let trunc_n = write_v4_to_v6_icmp_error_into(
        &mut trunc_dst,
        &trunc_l3,
        ROUTER_V6,
        CLIENT_V6,
        Some(ORIG_CLIENT_PORT),
    )
    .expect("RFC 792 truncated 28B MF=1 quote advertising 1500B must translate");
    assert_eq!(trunc_n, trunc_l3.len() + NAT64_V4_TO_V6_MAX_L3_DELTA);
    verify_outer_icmpv6_packet(
        &trunc_dst[..trunc_n],
        PROTO_UDP,
        true,
        ORIG_CLIENT_PORT,
        SERVER_DST_PORT,
        FRAG_IDENT,
        1500 - 20 + 8,
        trunc_l4_tail4,
        "udp-rfc792-truncated-1500",
    );

    // Defense-in-depth symmetry with `embedded_v6_to_v4_layout`: a quoted
    // non-first IPv4 fragment (offset > 0) has no L4 header and must be
    // rejected (`None`) rather than rewriting payload bytes as ports.
    let mut nonfirst_q = build_quoted_v4(
        PROTO_UDP,
        FRAG_IDENT,
        true,
        XLATED_SRC_PORT,
        SERVER_DST_PORT,
        0,
    );
    nonfirst_q[6..8].copy_from_slice(&(0x2000u16 | 10u16).to_be_bytes());
    let nonfirst_l3 = build_icmpv4_error_l3(&nonfirst_q);
    let mut nonfirst_dst = vec![0xEEu8; nonfirst_l3.len() + NAT64_V4_TO_V6_MAX_L3_DELTA];
    assert!(
        write_v4_to_v6_icmp_error_into(
            &mut nonfirst_dst,
            &nonfirst_l3,
            ROUTER_V6,
            CLIENT_V6,
            Some(ORIG_CLIENT_PORT),
        )
        .is_none(),
        "quoted non-first IPv4 fragment (offset > 0) must be rejected fail-closed"
    );
}

#[test]
fn nat64_v4_to_v6_icmp_error_unfragmented_control_19441() {
    // Control arm: MF=0, offset=0 must NOT emit a Fragment Header and must
    // grow by exactly +40 L3 bytes (+44 with untagged->VLAN).
    let quoted = build_quoted_v4(
        PROTO_UDP,
        FRAG_IDENT,
        false,
        XLATED_SRC_PORT,
        SERVER_DST_PORT,
        0,
    );
    let expected_l4_tail4: [u8; 4] = quoted[24..28].try_into().unwrap();
    let l3_pkt = build_icmpv4_error_l3(&quoted);
    let eth_frame = wrap_untagged_eth_v4(&l3_pkt);
    let expected_v6_len = l3_pkt.len() + 2 * NAT64_HEADER_DELTA as usize;

    for (vlan_id, eth_len) in [(0u16, 14usize), (80u16, 18usize)] {
        let mut frame_dst = vec![0xEEu8; eth_frame.len() + NAT64_V4_TO_V6_MAX_FRAME_DELTA];
        let written = build_nat64_v4_to_v6_icmp_error_frame_into(
            &mut frame_dst,
            &eth_frame,
            ROUTER_V6,
            CLIENT_V6,
            Some(ORIG_CLIENT_PORT),
            [0x11; 6],
            [0x22; 6],
            vlan_id,
        )
        .expect("MF=0 control must translate");
        assert_eq!(
            written,
            eth_len + expected_v6_len,
            "MF=0 control must not add an 8-byte Fragment Header"
        );
        verify_outer_icmpv6_packet(
            &frame_dst[eth_len..written],
            PROTO_UDP,
            false,
            ORIG_CLIENT_PORT,
            SERVER_DST_PORT,
            FRAG_IDENT,
            8,
            expected_l4_tail4,
            &format!("mf0-control/vlan={vlan_id}"),
        );
    }
}

#[test]
fn nat64_v4_to_v6_icmp_error_quoted_first_frag_truncates_to_ipv6_min_mtu_19441() {
    // Boundary & oversized cases around IPV6_MIN_MTU (1280 bytes):
    //   outer IPv6 (40) + ICMPv6 (8) + embedded IPv6 (40) + FragHdr (8) = 96B
    //   => max embedded L4 bytes for MF=1 is 1280 - 96 = 1184 bytes.
    //   => max embedded L4 bytes for MF=0 is 1280 - 88 = 1192 bytes.
    //
    // At extra_payload_len = 1184 (l4_len = 1192):
    //   - MF=0 lands on exact 1280B with zero truncation.
    //   - MF=1 would be 1288B without RFC 7915 §4.2 / RFC 4443 §2.4(c)
    //     truncation; it must cleanly truncate L4 to 1184B so outer IPv6 == 1280B.
    // At extra_payload_len = 1392 (l4_len = 1400):
    //   - MF=1 must also cleanly truncate to outer IPv6 == 1280B.
    let mf0_boundary = build_quoted_v4(
        PROTO_UDP,
        FRAG_IDENT,
        false,
        XLATED_SRC_PORT,
        SERVER_DST_PORT,
        1184, // l4_len = 1192 -> 40 + 8 + 40 + 1192 = 1280
    );
    let mf0_l4_tail4: [u8; 4] = mf0_boundary[24..28].try_into().unwrap();
    let mf0_l3 = build_icmpv4_error_l3(&mf0_boundary);
    let mf0_frame = wrap_untagged_eth_v4(&mf0_l3);
    let mut dst = vec![0xEEu8; mf0_frame.len() + NAT64_V4_TO_V6_MAX_FRAME_DELTA];
    let n = build_nat64_v4_to_v6_icmp_error_frame_into(
        &mut dst,
        &mf0_frame,
        ROUTER_V6,
        CLIENT_V6,
        Some(ORIG_CLIENT_PORT),
        [0x11; 6],
        [0x22; 6],
        0,
    )
    .expect("MF=0 exact 1280B boundary must succeed");
    assert_eq!(n - 14, IPV6_MIN_MTU as usize);
    verify_outer_icmpv6_packet(
        &dst[14..n],
        PROTO_UDP,
        false,
        ORIG_CLIENT_PORT,
        SERVER_DST_PORT,
        FRAG_IDENT,
        1192,
        mf0_l4_tail4,
        "mf0-exact-1280",
    );

    for extra_payload_len in [1184usize, 1200usize, 1392usize] {
        let l4_len = 8 + extra_payload_len;
        let quoted = build_quoted_v4(
            PROTO_UDP,
            FRAG_IDENT,
            true,
            XLATED_SRC_PORT,
            SERVER_DST_PORT,
            extra_payload_len,
        );
        let q_l4_tail4: [u8; 4] = quoted[24..28].try_into().unwrap();
        let l3_pkt = build_icmpv4_error_l3(&quoted);
        let eth_frame = wrap_untagged_eth_v4(&l3_pkt);

        for (vlan_id, eth_len) in [(0u16, 14usize), (80u16, 18usize)] {
            let mut frame_dst = vec![0xEEu8; eth_frame.len() + NAT64_V4_TO_V6_MAX_FRAME_DELTA];
            let written = build_nat64_v4_to_v6_icmp_error_frame_into(
                &mut frame_dst,
                &eth_frame,
                ROUTER_V6,
                CLIENT_V6,
                Some(ORIG_CLIENT_PORT),
                [0x11; 6],
                [0x22; 6],
                vlan_id,
            )
            .expect("oversized MF=1 first-frag quote must truncate cleanly, not drop");
            let v6 = &frame_dst[eth_len..written];
            assert_eq!(
                v6.len(),
                IPV6_MIN_MTU as usize,
                "oversized MF=1 quote (l4={l4_len}, vlan={vlan_id}) must truncate to 1280B IPv6 min MTU"
            );
            verify_outer_icmpv6_packet(
                v6,
                PROTO_UDP,
                true,
                ORIG_CLIENT_PORT,
                SERVER_DST_PORT,
                FRAG_IDENT,
                l4_len + NAT64_FRAGMENT_HEADER_LEN as usize,
                q_l4_tail4,
                &format!("mf1-oversized-l4={l4_len}/vlan={vlan_id}"),
            );
        }
    }
}
