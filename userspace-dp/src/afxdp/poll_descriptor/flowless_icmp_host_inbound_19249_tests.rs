//! #19249: host-bound ICMP errors/PMTUD, IPv6 ND, and ICMPv4 router-discovery
//! are always flowless (#3290), so `flowless_local_delivery_verdict` MUST pass
//! the verified `extra.icmp_type` to `host_inbound_gated_lo0_action` instead of
//! hardcoded `0` — while keeping non-first fragments, truncated ICMP headers,
//! IPv6 AH chains, invalid `l4_offset`, and disallowed ICMP types strictly
//! fail-closed (`HostInboundDeny`).

use super::*;
use crate::afxdp::forwarding::{
    zone_host_inbound_from_tokens, zone_host_inbound_from_tokens_except,
};
use crate::afxdp::frame::term_match_extra_from_frame;
use crate::afxdp::test_fixtures::wg_outer_mtu_snapshot;
use crate::afxdp::tests_support::{
    build_gre_to_self_outer_frame_with_inner, gre_to_self_native_untagged_snapshot,
    gre_to_self_outer_meta, txn_ha_state, txn_run_descriptor_checked,
    txn_run_descriptor_with_deliveries,
};
use crate::afxdp::wg::tests::established_pair;
use crate::filter::TermMatchExtra;
use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_UDP};
use crate::session::SessionKey;
use arc_swap::ArcSwap;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, mpsc};

const ZONE: u32 = 7;
const INGRESS_IF: i32 = 6;
const SRC_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const DST_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 99, 1);
const SRC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 9);
const DST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);

fn fw_zone(services: &[&str], protocols: &[&str], protocols_except: &[&str]) -> ForwardingState {
    let mut fw = ForwardingState::default();
    let svcs: Vec<String> = services.iter().map(|s| (*s).to_string()).collect();
    let protos: Vec<String> = protocols.iter().map(|s| (*s).to_string()).collect();
    let excepts: Vec<String> = protocols_except.iter().map(|s| (*s).to_string()).collect();
    fw.zone_host_inbound.insert(
        ZONE,
        zone_host_inbound_from_tokens_except(&svcs, &protos, &excepts),
    );
    fw
}

fn l3_flow_v4(protocol: u8, src: Ipv4Addr, dst: Ipv4Addr) -> SessionFlow {
    let src_ip = IpAddr::V4(src);
    let dst_ip = IpAddr::V4(dst);
    SessionFlow {
        src_ip,
        dst_ip,
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol,
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    }
}

fn l3_flow_v6(protocol: u8, src: Ipv6Addr, dst: Ipv6Addr) -> SessionFlow {
    let src_ip = IpAddr::V6(src);
    let dst_ip = IpAddr::V6(dst);
    SessionFlow {
        src_ip,
        dst_ip,
        forward_key: SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol,
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    }
}

fn build_v4_icmp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    frag_off: u16,
    icmp_type: u8,
    icmp_code: u8,
    extra_icmp_bytes: &[u8],
) -> Vec<u8> {
    let l4_len = 2 + extra_icmp_bytes.len();
    let total_len = (20 + l4_len) as u16;
    let mut pkt = Vec::with_capacity(20 + l4_len);
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x12, 0x34]);
    pkt.extend_from_slice(&frag_off.to_be_bytes());
    pkt.extend_from_slice(&[64, PROTO_ICMP, 0, 0]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let ip_sum = checksum16(&pkt[..20]);
    pkt[10] = (ip_sum >> 8) as u8;
    pkt[11] = ip_sum as u8;

    let mut icmp = Vec::with_capacity(l4_len);
    icmp.push(icmp_type);
    icmp.push(icmp_code);
    icmp.extend_from_slice(extra_icmp_bytes);
    if icmp.len() >= 4 {
        icmp[2] = 0;
        icmp[3] = 0;
        let icmp_sum = checksum16(&icmp);
        icmp[2] = (icmp_sum >> 8) as u8;
        icmp[3] = icmp_sum as u8;
    }
    pkt.extend_from_slice(&icmp);
    pkt
}

fn build_v4_icmp_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    frag_off: u16,
    icmp_type: u8,
    icmp_code: u8,
    extra_icmp_bytes: &[u8],
) -> (Vec<u8>, UserspaceDpMeta) {
    let pkt = build_v4_icmp_packet(src, dst, frag_off, icmp_type, icmp_code, extra_icmp_bytes);
    let mut frame = vec![0u8; 14];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&pkt);
    let mut flow_src_addr = [0u8; 16];
    let mut flow_dst_addr = [0u8; 16];
    flow_src_addr[..4].copy_from_slice(&src.octets());
    flow_dst_addr[..4].copy_from_slice(&dst.octets());
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: INGRESS_IF as u32,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42.min(frame.len() as u16),
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        flow_src_addr,
        flow_dst_addr,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    (frame, meta)
}

fn build_v6_icmp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    frag_hdr: Option<u16>,
    icmp_type: u8,
    icmp_code: u8,
    extra_icmp_bytes: &[u8],
) -> Vec<u8> {
    let l4_len = 2 + extra_icmp_bytes.len();
    let payload_len = (frag_hdr.map_or(0, |_| 8) + l4_len) as u16;
    let next_hdr = if frag_hdr.is_some() { 44 } else { PROTO_ICMPV6 };
    let mut pkt = Vec::with_capacity(40 + payload_len as usize);
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.push(next_hdr);
    pkt.push(255); // hop limit 255 (valid for ND as well as errors)
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    if let Some(off_flags) = frag_hdr {
        pkt.push(PROTO_ICMPV6);
        pkt.push(0);
        pkt.extend_from_slice(&off_flags.to_be_bytes());
        pkt.extend_from_slice(&0x0102_0304u32.to_be_bytes());
    }
    let mut icmp = Vec::with_capacity(l4_len);
    icmp.push(icmp_type);
    icmp.push(icmp_code);
    icmp.extend_from_slice(extra_icmp_bytes);
    if icmp.len() >= 4 {
        icmp[2] = 0;
        icmp[3] = 0;
        let sum = checksum16_ipv6(src, dst, PROTO_ICMPV6, &icmp);
        icmp[2] = (sum >> 8) as u8;
        icmp[3] = sum as u8;
    }
    pkt.extend_from_slice(&icmp);
    pkt
}

fn build_v6_icmp_frame(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    frag_hdr: Option<u16>,
    icmp_type: u8,
    icmp_code: u8,
    extra_icmp_bytes: &[u8],
) -> (Vec<u8>, UserspaceDpMeta) {
    let pkt = build_v6_icmp_packet(src, dst, frag_hdr, icmp_type, icmp_code, extra_icmp_bytes);
    let mut frame = vec![0u8; 14];
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&pkt);
    let l4_offset = if frag_hdr.is_some() {
        14 + 40 + 8
    } else {
        14 + 40
    };
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: INGRESS_IF as u32,
        l3_offset: 14,
        l4_offset: l4_offset as u16,
        payload_offset: (l4_offset + 8).min(frame.len()) as u16,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        flow_src_addr: src.octets(),
        flow_dst_addr: dst.octets(),
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    (frame, meta)
}

fn eval_flowless(
    fw: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    counters: &mut BatchCounters,
) -> FlowlessLocalVerdict {
    let extra = term_match_extra_from_frame(frame, meta);
    flowless_local_delivery_verdict(
        fw,
        None,
        extra,
        flow,
        flow,
        crate::nat::NatDecision::default(),
        meta,
        meta.ingress_ifindex as i32,
        ZONE,
        Some(ZONE),
        frame.len() as u64,
        1_000,
        counters,
    )
}

/// #19249: ICMPv4 errors/PMTUD (types 3, 11, 12) are always flowless (#3290)
/// and MUST be globally admitted on any configured zone without `any-service`,
/// while cross-family IPv4-carrying-protocol-58 stays denied (#7520).
/// RED on revert: hardcoding `icmp_first_l4_byte = 0` turns every error into
/// `HostInboundDeny`.
#[test]
fn flowless_icmpv4_errors_globally_admitted_without_any_service_19249() {
    let zones = [
        ("empty", fw_zone(&[], &[], &[])),
        ("ssh-only", fw_zone(&["ssh"], &[], &[])),
        ("ping-only", fw_zone(&["ping"], &[], &[])),
    ];
    let error_cases = [
        (3u8, 4u8, "dest-unreach/frag-needed"),
        (3u8, 1u8, "dest-unreach/host-unreachable"),
        (11u8, 0u8, "time-exceeded"),
        (12u8, 0u8, "parameter-problem"),
    ];
    for (zone_label, fw) in &zones {
        for (icmp_type, icmp_code, label) in error_cases {
            let (frame, meta) = build_v4_icmp_frame(
                SRC_V4,
                DST_V4,
                0,
                icmp_type,
                icmp_code,
                &[0, 0, 0, 0, 0x05, 0x78],
            );
            let flow = l3_flow_v4(PROTO_ICMP, SRC_V4, DST_V4);
            let mut counters = BatchCounters::default();
            assert_eq!(
                eval_flowless(fw, &frame, meta, &flow, &mut counters),
                FlowlessLocalVerdict::Deliver,
                "#19249: ICMPv4 {label} (type {icmp_type} code {icmp_code}) must be \
                 globally admitted on {zone_label} zone"
            );
        }
    }

    // First fragment (MF=1, offset=0) with a readable >=2B ICMPv4 error header
    // carries the real L4 header at l4_offset and is admitted on ssh-only zone.
    let fw = fw_zone(&["ssh"], &[], &[]);
    let (v4_first_frag, v4_first_frag_meta) =
        build_v4_icmp_frame(SRC_V4, DST_V4, 0x2000, 3, 4, &[0, 0, 0, 0, 0x05, 0x78]);
    let v4_flow = l3_flow_v4(PROTO_ICMP, SRC_V4, DST_V4);
    assert_eq!(
        eval_flowless(
            &fw,
            &v4_first_frag,
            v4_first_frag_meta,
            &v4_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::Deliver,
        "#19249: first-fragment IPv4 ICMP error (MF=1, offset=0) with readable L4 \
         must be globally admitted"
    );

    // Cross-family negative control (#7520/#19249): IPv4 packet carrying proto
    // 58 with first L4 byte = 2 (ICMPv6 PTB) must NOT ride the ICMPv6 accept.
    let (mut frame, mut meta) =
        build_v4_icmp_frame(SRC_V4, DST_V4, 0, 2, 0, &[0, 0, 0, 0, 0x05, 0x00]);
    frame[14 + 9] = PROTO_ICMPV6;
    meta.protocol = PROTO_ICMPV6;
    let flow = l3_flow_v4(PROTO_ICMPV6, SRC_V4, DST_V4);
    assert_eq!(
        eval_flowless(&fw, &frame, meta, &flow, &mut BatchCounters::default()),
        FlowlessLocalVerdict::HostInboundDeny,
        "#7520: IPv4 packet with protocol 58 and type 2 must stay denied"
    );
}

/// #19249: ICMPv6 errors/PMTUD (types 1, 2, 3, 4) are always flowless (#3290)
/// and MUST be globally admitted on any configured zone without `any-service`,
/// while cross-family IPv6-carrying-protocol-1 stays denied (#7520).
/// RED on revert: hardcoding `icmp_first_l4_byte = 0` denies every type.
#[test]
fn flowless_icmpv6_errors_globally_admitted_without_any_service_19249() {
    let zones = [
        ("empty", fw_zone(&[], &[], &[])),
        ("ssh-only", fw_zone(&["ssh"], &[], &[])),
        ("ping-only", fw_zone(&["ping"], &[], &[])),
    ];
    let error_cases = [
        (1u8, 0u8, "dest-unreachable"),
        (2u8, 0u8, "packet-too-big"),
        (3u8, 0u8, "time-exceeded"),
        (4u8, 0u8, "parameter-problem"),
    ];
    for (zone_label, fw) in &zones {
        for (icmp_type, icmp_code, label) in error_cases {
            let (frame, meta) = build_v6_icmp_frame(
                SRC_V6,
                DST_V6,
                None,
                icmp_type,
                icmp_code,
                &[0, 0, 0x00, 0x00, 0x05, 0x78],
            );
            let flow = l3_flow_v6(PROTO_ICMPV6, SRC_V6, DST_V6);
            let mut counters = BatchCounters::default();
            assert_eq!(
                eval_flowless(fw, &frame, meta, &flow, &mut counters),
                FlowlessLocalVerdict::Deliver,
                "#19249: ICMPv6 {label} (type {icmp_type}) must be globally admitted \
                 on {zone_label} zone"
            );
        }
    }

    // First fragment (M=1, offset=0) with a readable >=2B ICMPv6 error header
    // carries the real L4 header at l4_offset and is admitted on ssh-only zone.
    let fw = fw_zone(&["ssh"], &[], &[]);
    let (v6_first_frag, v6_first_frag_meta) = build_v6_icmp_frame(
        SRC_V6,
        DST_V6,
        Some(0x0001),
        2,
        0,
        &[0, 0, 0, 0, 0x05, 0x78],
    );
    let v6_flow = l3_flow_v6(PROTO_ICMPV6, SRC_V6, DST_V6);
    assert_eq!(
        eval_flowless(
            &fw,
            &v6_first_frag,
            v6_first_frag_meta,
            &v6_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::Deliver,
        "#19249: first-fragment IPv6 ICMPv6 PTB (M=1, offset=0) with readable L4 \
         must be globally admitted"
    );

    // Cross-family negative control (#7520/#19249): IPv6 packet with
    // next-header 1 (ICMPv4) and type 3 must NOT ride the ICMPv4 accept.
    let (mut frame, mut meta) =
        build_v6_icmp_frame(SRC_V6, DST_V6, None, 3, 4, &[0, 0, 0, 0, 0x05, 0x00]);
    frame[14 + 6] = PROTO_ICMP;
    meta.protocol = PROTO_ICMP;
    let flow = l3_flow_v6(PROTO_ICMP, SRC_V6, DST_V6);
    assert_eq!(
        eval_flowless(&fw, &frame, meta, &flow, &mut BatchCounters::default()),
        FlowlessLocalVerdict::HostInboundDeny,
        "#7520: IPv6 packet with next-header 1 and type 3 must stay denied"
    );
}

/// #19249: IPv6 Neighbor Discovery (133-136) is flowless and admitted by
/// default on configured zones, withdrawn by `protocols ndp except` (#15671),
/// and Redirect (137) is always denied (#13982).
/// RED on revert: hardcoding `icmp_first_l4_byte = 0` denies all ND 133-136.
#[test]
fn flowless_ipv6_nd_default_admit_and_ndp_except_deny_19249() {
    let default_fw = fw_zone(&["ssh"], &[], &[]);
    let ndp_except_fw = fw_zone(&[], &["all"], &["ndp"]);
    let flow = l3_flow_v6(PROTO_ICMPV6, SRC_V6, DST_V6);

    for nd_type in [133u8, 134, 135, 136] {
        let (frame, meta) =
            build_v6_icmp_frame(SRC_V6, DST_V6, None, nd_type, 0, &[0, 0, 0, 0, 0, 0]);
        assert_eq!(
            eval_flowless(
                &default_fw,
                &frame,
                meta,
                &flow,
                &mut BatchCounters::default()
            ),
            FlowlessLocalVerdict::Deliver,
            "#19249: IPv6 ND type {nd_type} must be admitted by default on ssh-only zone"
        );
        assert_eq!(
            eval_flowless(
                &ndp_except_fw,
                &frame,
                meta,
                &flow,
                &mut BatchCounters::default()
            ),
            FlowlessLocalVerdict::HostInboundDeny,
            "#15671/#19249: IPv6 ND type {nd_type} must be denied when `ndp except` is set"
        );
    }

    // Redirect (137) is never admitted by ND default or `protocols all`.
    let (frame_137, meta_137) =
        build_v6_icmp_frame(SRC_V6, DST_V6, None, 137, 0, &[0, 0, 0, 0, 0, 0]);
    assert_eq!(
        eval_flowless(
            &default_fw,
            &frame_137,
            meta_137,
            &flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "#13982: ICMPv6 Redirect (137) must stay denied on default zone"
    );
    assert_eq!(
        eval_flowless(
            &ndp_except_fw,
            &frame_137,
            meta_137,
            &flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "#13982: ICMPv6 Redirect (137) must stay denied on protocols-all zone"
    );
}

/// #19249: ICMPv4 Router Advertisement (9) and Router Solicitation (10) are
/// flowless and gated on the zone's `router-discovery` protocol token (both
/// unicast and multicast catalog destinations 224.0.0.1 / 224.0.0.2).
/// RED on revert: hardcoding `icmp_first_l4_byte = 0` denies 9/10 even when
/// `router-discovery` is configured.
#[test]
fn flowless_icmpv4_router_discovery_gated_by_zone_token_19249() {
    let rd_fw = fw_zone(&[], &["router-discovery"], &[]);
    let no_rd_fw = fw_zone(&["ssh", "ping"], &[], &[]);
    let dsts = [
        (DST_V4, "unicast"),
        (Ipv4Addr::new(224, 0, 0, 1), "all-hosts-mcast"),
        (Ipv4Addr::new(224, 0, 0, 2), "all-routers-mcast"),
    ];

    for (dst, dst_label) in dsts {
        for rd_type in [9u8, 10u8] {
            let (frame, meta) =
                build_v4_icmp_frame(SRC_V4, dst, 0, rd_type, 0, &[0, 0, 0, 0, 0, 0]);
            let flow = l3_flow_v4(PROTO_ICMP, SRC_V4, dst);
            assert_eq!(
                eval_flowless(&rd_fw, &frame, meta, &flow, &mut BatchCounters::default()),
                FlowlessLocalVerdict::Deliver,
                "#19249: ICMPv4 type {rd_type} to {dst_label} must be admitted with \
                 `protocols router-discovery`"
            );
            assert_eq!(
                eval_flowless(
                    &no_rd_fw,
                    &frame,
                    meta,
                    &flow,
                    &mut BatchCounters::default()
                ),
                FlowlessLocalVerdict::HostInboundDeny,
                "#19249: ICMPv4 type {rd_type} to {dst_label} must be denied without \
                 `protocols router-discovery`"
            );
        }
    }
}

/// #19249 security boundary: non-first fragments, truncated/slack-padded ICMP,
/// IPv6 AH-obscured chains, invalid `meta.l4_offset`, and synthetic
/// `!l4_present` / `is_fragment` extras MUST still fail closed
/// (`HostInboundDeny`) — never leaking payload/slack/header bytes into the
/// #3171 global ICMP error accept.
#[test]
fn flowless_icmp_non_first_frag_truncated_ah_and_bad_l4_offset_fail_closed_19249() {
    let fw = fw_zone(&["ssh"], &[], &[]);

    // 1. Non-first IPv4 ICMP fragment (offset = 8 bytes) whose payload starts
    //    with byte 3 (Destination Unreachable).
    let (v4_frag, v4_frag_meta) =
        build_v4_icmp_frame(SRC_V4, DST_V4, 0x0001, 3, 4, &[0, 0, 0, 0, 0, 0]);
    let v4_flow = l3_flow_v4(PROTO_ICMP, SRC_V4, DST_V4);
    assert_eq!(
        eval_flowless(
            &fw,
            &v4_frag,
            v4_frag_meta,
            &v4_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "non-first IPv4 ICMP fragment must fail closed even when payload byte 0 == 3"
    );

    // 2. Non-first IPv6 ICMPv6 fragment (offset != 0) whose payload starts with
    //    byte 2 (Packet Too Big).
    let (v6_frag, v6_frag_meta) =
        build_v6_icmp_frame(SRC_V6, DST_V6, Some(0x0008), 2, 0, &[0, 0, 0, 0, 0, 0]);
    let v6_flow = l3_flow_v6(PROTO_ICMPV6, SRC_V6, DST_V6);
    assert_eq!(
        eval_flowless(
            &fw,
            &v6_frag,
            v6_frag_meta,
            &v6_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "non-first IPv6 ICMPv6 fragment must fail closed even when payload byte 0 == 2"
    );

    // 3. Truncated IPv4 ICMP (declared total_len = 21 => only 1 ICMP byte)
    //    with Ethernet slack bytes after declared_end containing type 3 code 4.
    let (mut v4_trunc, v4_trunc_meta) =
        build_v4_icmp_frame(SRC_V4, DST_V4, 0, 3, 4, &[0, 0, 0, 0, 0, 0]);
    v4_trunc[14 + 2..14 + 4].copy_from_slice(&21u16.to_be_bytes());
    assert_eq!(
        eval_flowless(
            &fw,
            &v4_trunc,
            v4_trunc_meta,
            &v4_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "truncated/slack-padded IPv4 ICMP (< 2 declared L4 bytes) must fail closed"
    );

    // 4. Truncated IPv6 ICMPv6 (declared payload_len = 1) with slack bytes.
    let (mut v6_trunc, v6_trunc_meta) =
        build_v6_icmp_frame(SRC_V6, DST_V6, None, 2, 0, &[0, 0, 0, 0, 0, 0]);
    v6_trunc[14 + 4..14 + 6].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        eval_flowless(
            &fw,
            &v6_trunc,
            v6_trunc_meta,
            &v6_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "truncated/slack-padded IPv6 ICMPv6 (< 2 declared L4 bytes) must fail closed"
    );

    // 5. IPv6 AH (51) wrapping ICMPv6 type 2 (PTB): AH obscures L4 (#10729).
    let ah_len = 16usize; // AH header: (2 + 2) * 4 = 16 bytes
    let icmp_body = [2u8, 0, 0, 0, 0, 0, 0x05, 0x78];
    let payload_len = (ah_len + icmp_body.len()) as u16;
    let mut ah_frame = vec![0u8; 14 + 40];
    ah_frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    ah_frame[14] = 0x60;
    ah_frame[14 + 4..14 + 6].copy_from_slice(&payload_len.to_be_bytes());
    ah_frame[14 + 6] = crate::ip_proto::PROTO_AH;
    ah_frame[14 + 7] = 64;
    ah_frame[14 + 8..14 + 24].copy_from_slice(&SRC_V6.octets());
    ah_frame[14 + 24..14 + 40].copy_from_slice(&DST_V6.octets());
    let mut ah_hdr = vec![0u8; ah_len];
    ah_hdr[0] = PROTO_ICMPV6;
    ah_hdr[1] = 2; // (2 + 2) * 4 = 16 bytes
    ah_frame.extend_from_slice(&ah_hdr);
    ah_frame.extend_from_slice(&icmp_body);
    let ah_meta = UserspaceDpMeta {
        ingress_ifindex: INGRESS_IF as u32,
        l3_offset: 14,
        l4_offset: (14 + 40 + ah_len) as u16,
        pkt_len: ah_frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        flow_src_addr: SRC_V6.octets(),
        flow_dst_addr: DST_V6.octets(),
        ..UserspaceDpMeta::default()
    };
    let ah_flow = crate::afxdp::frame::l3_enforcement_flow_from_frame(&ah_frame, ah_meta)
        .expect("AH flowless L3 context");
    assert_eq!(ah_flow.forward_key.protocol, crate::ip_proto::PROTO_AH);
    assert_eq!(
        eval_flowless(
            &fw,
            &ah_frame,
            ah_meta,
            &ah_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "IPv6 AH-wrapped ICMPv6 PTB must fail closed"
    );

    // 6. Unstamped/corrupted `meta.l4_offset = 0` where Ethernet byte 0 == 3
    //    must fail closed (never read Ethernet header as ICMP type).
    let (mut bad_l4_frame, mut bad_l4_meta) =
        build_v4_icmp_frame(SRC_V4, DST_V4, 0, 8, 0, &[0, 0, 0, 0, 0, 0]);
    bad_l4_frame[0] = 3; // forged Ethernet dst MAC byte 0 == ICMPv4 Dest Unreachable
    bad_l4_meta.l4_offset = 0;
    let bad_extra = term_match_extra_from_frame(&bad_l4_frame, bad_l4_meta);
    assert!(
        !bad_extra.l4_present && bad_extra.icmp_type == 0,
        "#19249: corrupted l4_offset < l3 + ihl must fail closed in term_match_extra_from_frame"
    );
    assert_eq!(
        eval_flowless(
            &fw,
            &bad_l4_frame,
            bad_l4_meta,
            &v4_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "#19249: corrupted l4_offset pointing into Ethernet/IP header must fail closed"
    );

    // 6b. IPv4 options (ihl = 24, so real L4 is at 14 + 24 = 38):
    //     - stale backward l4_offset = 34 (into IPv4 options byte == 3) -> fail closed
    //     - stale forward l4_offset = 42 (into ICMP payload byte == 3) -> fail closed
    //     - exact control l4_offset = 38 with real ICMP type 3 -> Deliver
    let mut opt_v4 = vec![0u8; 14 + 24 + 8];
    opt_v4[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    opt_v4[14] = 0x46; // IPv4, IHL = 6 (24 bytes)
    opt_v4[14 + 2..14 + 4].copy_from_slice(&(24u16 + 8).to_be_bytes());
    opt_v4[14 + 8] = 64;
    opt_v4[14 + 9] = PROTO_ICMP;
    opt_v4[14 + 12..14 + 16].copy_from_slice(&SRC_V4.octets());
    opt_v4[14 + 16..14 + 20].copy_from_slice(&DST_V4.octets());
    opt_v4[34] = 3; // IPv4 option byte 0 == 3 (must not leak on stale l4_offset = 34)
    opt_v4[38] = 8; // real ICMP type = Echo Request (denied on ssh-only zone)
    opt_v4[42] = 3; // ICMP payload byte == 3 (must not leak on shifted l4_offset = 42)
    let mut opt_src = [0u8; 16];
    let mut opt_dst = [0u8; 16];
    opt_src[..4].copy_from_slice(&SRC_V4.octets());
    opt_dst[..4].copy_from_slice(&DST_V4.octets());
    let opt_v4_len = opt_v4.len() as u16;
    let mk_opt_meta = |l4_offset: u16| UserspaceDpMeta {
        ingress_ifindex: INGRESS_IF as u32,
        l3_offset: 14,
        l4_offset,
        pkt_len: opt_v4_len,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        flow_src_addr: opt_src,
        flow_dst_addr: opt_dst,
        ..UserspaceDpMeta::default()
    };
    for bad_off in [34u16, 42u16] {
        let m = mk_opt_meta(bad_off);
        let ex = term_match_extra_from_frame(&opt_v4, m);
        assert!(
            !ex.l4_present && ex.icmp_type == 0,
            "#19249: IPv4 ihl=24 with non-exact l4_offset={bad_off} must fail closed"
        );
        assert_eq!(
            eval_flowless(&fw, &opt_v4, m, &v4_flow, &mut BatchCounters::default()),
            FlowlessLocalVerdict::HostInboundDeny,
            "#19249: IPv4 ihl=24 with shifted l4_offset={bad_off} must be denied"
        );
    }
    opt_v4[38] = 3; // real ICMPv4 Dest Unreachable at exact l3 + ihl
    opt_v4[39] = 4;
    let exact_meta = mk_opt_meta(38);
    let exact_extra = term_match_extra_from_frame(&opt_v4, exact_meta);
    assert!(exact_extra.l4_present && exact_extra.icmp_type == 3);
    assert_eq!(
        eval_flowless(
            &fw,
            &opt_v4,
            exact_meta,
            &v4_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::Deliver,
        "control: IPv4 ihl=24 with exact l4_offset=38 and real type 3 must Deliver"
    );

    // 6c. IPv6 corrupted `meta.l4_offset < l3 + 40` pointing into the IPv6
    //     header (where byte == 2) must fail closed.
    let (mut bad_v6_frame, mut bad_v6_meta) =
        build_v6_icmp_frame(SRC_V6, DST_V6, None, 128, 0, &[0, 0, 0, 0, 0, 0]);
    bad_v6_frame[14 + 36] = 2;
    bad_v6_meta.l4_offset = 14 + 36;
    let bad_v6_extra = term_match_extra_from_frame(&bad_v6_frame, bad_v6_meta);
    assert!(
        !bad_v6_extra.l4_present && bad_v6_extra.icmp_type == 0,
        "#19249: IPv6 l4_offset < l3 + 40 must fail closed in term_match_extra_from_frame"
    );
    assert_eq!(
        eval_flowless(
            &fw,
            &bad_v6_frame,
            bad_v6_meta,
            &v6_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "#19249: IPv6 l4_offset < l3 + 40 must be denied"
    );

    // 7. Defense-in-depth directly on `flowless_local_delivery_verdict`:
    //    even a synthetic `TermMatchExtra` carrying `icmp_type: 3` fails
    //    closed when `!l4_present` OR `is_fragment`.
    let (_, valid_meta) = build_v4_icmp_frame(SRC_V4, DST_V4, 0, 3, 4, &[0, 0, 0, 0, 0, 0]);
    for synthetic in [
        TermMatchExtra {
            l4_present: false,
            is_fragment: false,
            icmp_type: 3,
            icmp_code: 4,
            ..Default::default()
        },
        TermMatchExtra {
            l4_present: true,
            is_fragment: true,
            icmp_type: 3,
            icmp_code: 4,
            ..Default::default()
        },
    ] {
        assert_eq!(
            flowless_local_delivery_verdict(
                &fw,
                None,
                synthetic,
                &v4_flow,
                &v4_flow,
                crate::nat::NatDecision::default(),
                valid_meta,
                INGRESS_IF,
                ZONE,
                Some(ZONE),
                64,
                1_000,
                &mut BatchCounters::default(),
            ),
            FlowlessLocalVerdict::HostInboundDeny,
            "synthetic extra with !l4_present or is_fragment must never admit icmp_type 3"
        );
    }
}

/// #19249: disallowed ICMP/ICMPv6 types stay denied, and ICMP type 0 is NEVER
/// admitted by any concrete service/protocol token (`system-services all` +
/// `protocols all`), pinning why passing `0` on `!icmp_l4_verified` is always
/// fail-closed on non-`any-service` zones.
#[test]
fn flowless_disallowed_icmp_types_and_type0_never_admitted_19249() {
    let ssh_fw = fw_zone(&["ssh"], &[], &[]);
    let all_concrete_fw = fw_zone(&["all"], &["all"], &[]);
    let v4_flow = l3_flow_v4(PROTO_ICMP, SRC_V4, DST_V4);
    let v6_flow = l3_flow_v6(PROTO_ICMPV6, SRC_V6, DST_V6);

    // Echo Request (8 / 128) denied on ssh-only zone.
    let (v4_echo, v4_echo_meta) = build_v4_icmp_frame(SRC_V4, DST_V4, 0, 8, 0, &[0, 0]); // 4-byte truncated echo (flowless)
    assert_eq!(
        eval_flowless(
            &ssh_fw,
            &v4_echo,
            v4_echo_meta,
            &v4_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "ICMPv4 Echo Request (8) must remain denied on ssh-only zone"
    );
    let (v6_echo, v6_echo_meta) = build_v6_icmp_frame(SRC_V6, DST_V6, None, 128, 0, &[0, 0]);
    assert_eq!(
        eval_flowless(
            &ssh_fw,
            &v6_echo,
            v6_echo_meta,
            &v6_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::HostInboundDeny,
        "ICMPv6 Echo Request (128) must remain denied on ssh-only zone"
    );

    // Type 0 (Echo Reply / Reserved) and non-admitted control types must stay
    // denied even under `system-services all` + `protocols all`.
    for v4_type in [0u8, 4, 5, 13, 14] {
        let (frame, meta) = build_v4_icmp_frame(SRC_V4, DST_V4, 0, v4_type, 0, &[0, 0, 0, 0, 0, 0]);
        assert_eq!(
            eval_flowless(
                &all_concrete_fw,
                &frame,
                meta,
                &v4_flow,
                &mut BatchCounters::default()
            ),
            FlowlessLocalVerdict::HostInboundDeny,
            "ICMPv4 type {v4_type} must never be admitted by system-services all + protocols all"
        );
    }
    for v6_type in [0u8, 129, 130, 131, 132, 137, 143] {
        let (frame, meta) =
            build_v6_icmp_frame(SRC_V6, DST_V6, None, v6_type, 0, &[0, 0, 0, 0, 0, 0]);
        assert_eq!(
            eval_flowless(
                &all_concrete_fw,
                &frame,
                meta,
                &v6_flow,
                &mut BatchCounters::default()
            ),
            FlowlessLocalVerdict::HostInboundDeny,
            "ICMPv6 type {v6_type} must never be admitted by system-services all + protocols all"
        );
    }

    // #19249 R1: cross-family ICMP protocol spoofing on a `system-services all`
    // + `protocols all` zone must fail closed at ALL three layers
    // (`term_match_extra_from_frame`, `flowless_local_delivery_verdict`, and
    // `ZoneHostInbound::admits`).
    let zone_hi = all_concrete_fw
        .zone_host_inbound
        .get(&ZONE)
        .expect("zone host-inbound present");
    let v4_proto58_flow = l3_flow_v4(PROTO_ICMPV6, SRC_V4, DST_V4);
    for spoof_v6_type in [128u8, 133, 134, 135, 136] {
        let (mut frame, mut meta) =
            build_v4_icmp_frame(SRC_V4, DST_V4, 0, spoof_v6_type, 0, &[0, 0, 0, 0, 0, 0]);
        frame[14 + 9] = PROTO_ICMPV6;
        meta.protocol = PROTO_ICMPV6;
        let extra = term_match_extra_from_frame(&frame, meta);
        assert!(
            !extra.l4_present && extra.icmp_type == 0,
            "#19249: AF_INET + proto 58 type {spoof_v6_type} must fail closed in inspect"
        );
        assert!(
            !zone_hi.admits(PROTO_ICMPV6, 0, false, spoof_v6_type),
            "#19249: ZoneHostInbound::admits must reject proto 58 on IPv4 (type {spoof_v6_type})"
        );
        assert_eq!(
            eval_flowless(
                &all_concrete_fw,
                &frame,
                meta,
                &v4_proto58_flow,
                &mut BatchCounters::default()
            ),
            FlowlessLocalVerdict::HostInboundDeny,
            "#19249: AF_INET + proto 58 type {spoof_v6_type} must be denied on \
             system-services all + protocols all zone"
        );
    }

    let v6_proto1_flow = l3_flow_v6(PROTO_ICMP, SRC_V6, DST_V6);
    for spoof_v4_type in [8u8, 9, 10] {
        let (mut frame, mut meta) =
            build_v6_icmp_frame(SRC_V6, DST_V6, None, spoof_v4_type, 0, &[0, 0, 0, 0, 0, 0]);
        frame[14 + 6] = PROTO_ICMP;
        meta.protocol = PROTO_ICMP;
        let extra = term_match_extra_from_frame(&frame, meta);
        assert!(
            !extra.l4_present && extra.icmp_type == 0,
            "#19249: AF_INET6 + proto 1 type {spoof_v4_type} must fail closed in inspect"
        );
        assert!(
            !zone_hi.admits(PROTO_ICMP, 0, true, spoof_v4_type),
            "#19249: ZoneHostInbound::admits must reject proto 1 on IPv6 (type {spoof_v4_type})"
        );
        assert_eq!(
            eval_flowless(
                &all_concrete_fw,
                &frame,
                meta,
                &v6_proto1_flow,
                &mut BatchCounters::default()
            ),
            FlowlessLocalVerdict::HostInboundDeny,
            "#19249: AF_INET6 + proto 1 type {spoof_v4_type} must be denied on \
             system-services all + protocols all zone"
        );
    }
}

/// #19249: after host-inbound admits a flowless ICMPv4/ICMPv6 error, the `lo0`
/// input filter (accept vs discard) and `to-zone junos-host` policy still
/// govern delivery, and flowless synthetic (0, 0) ports fail closed against
/// port-constrained `lo0` terms (`ports_unknown = true`).
#[test]
fn flowless_icmp_lo0_filter_and_junos_host_policy_interaction_19249() {
    // (a) lo0 accept (with trailing catch-all discard so the accept term is
    //     non-vacuously proven to match) -> Deliver; lo0 discard matching
    //     icmp-type -> Filtered.
    let mut fw_accept = fw_zone(&["ssh"], &[], &[]);
    fw_accept.filter_state = crate::filter::parse_filter_state(
        &[
            crate::FirewallFilterSnapshot {
                name: "lo0-v4".into(),
                family: "inet".into(),
                terms: vec![
                    crate::FirewallTermSnapshot {
                        name: "allow-icmp-err".into(),
                        protocols: vec!["icmp".into()],
                        icmp_types: vec![3],
                        action: "accept".into(),
                        ..Default::default()
                    },
                    crate::FirewallTermSnapshot {
                        name: "drop-rest".into(),
                        action: "discard".into(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            crate::FirewallFilterSnapshot {
                name: "lo0-v6".into(),
                family: "inet6".into(),
                terms: vec![
                    crate::FirewallTermSnapshot {
                        name: "allow-icmp6-ptb".into(),
                        protocols: vec!["icmpv6".into()],
                        icmp_types: vec![2],
                        action: "accept".into(),
                        ..Default::default()
                    },
                    crate::FirewallTermSnapshot {
                        name: "drop-rest".into(),
                        action: "discard".into(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        ],
        &[],
        &[],
        "lo0-v4",
        "lo0-v6",
    )
    .expect("lo0 accept filters compile");

    let (v4_frame, v4_meta) =
        build_v4_icmp_frame(SRC_V4, DST_V4, 0, 3, 4, &[0, 0, 0, 0, 0x05, 0x78]);
    let v4_flow = l3_flow_v4(PROTO_ICMP, SRC_V4, DST_V4);
    let (v6_frame, v6_meta) =
        build_v6_icmp_frame(SRC_V6, DST_V6, None, 2, 0, &[0, 0, 0, 0, 0x05, 0x78]);
    let v6_flow = l3_flow_v6(PROTO_ICMPV6, SRC_V6, DST_V6);

    assert_eq!(
        eval_flowless(
            &fw_accept,
            &v4_frame,
            v4_meta,
            &v4_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::Deliver,
        "ICMPv4 type 3 admitted by host-inbound and accepted by lo0 must Deliver"
    );
    assert_eq!(
        eval_flowless(
            &fw_accept,
            &v6_frame,
            v6_meta,
            &v6_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::Deliver,
        "ICMPv6 type 2 admitted by host-inbound and accepted by lo0 must Deliver"
    );

    let mut fw_discard = fw_zone(&["ssh"], &[], &[]);
    fw_discard.filter_state = crate::filter::parse_filter_state(
        &[
            crate::FirewallFilterSnapshot {
                name: "lo0-v4".into(),
                family: "inet".into(),
                terms: vec![crate::FirewallTermSnapshot {
                    name: "drop-icmp-err".into(),
                    protocols: vec!["icmp".into()],
                    icmp_types: vec![3],
                    action: "discard".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::FirewallFilterSnapshot {
                name: "lo0-v6".into(),
                family: "inet6".into(),
                terms: vec![crate::FirewallTermSnapshot {
                    name: "drop-icmp6-ptb".into(),
                    protocols: vec!["icmpv6".into()],
                    icmp_types: vec![2],
                    action: "discard".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        &[],
        &[],
        "lo0-v4",
        "lo0-v6",
    )
    .expect("lo0 discard filters compile");

    let mut c4 = BatchCounters::default();
    assert_eq!(
        eval_flowless(&fw_discard, &v4_frame, v4_meta, &v4_flow, &mut c4),
        FlowlessLocalVerdict::Filtered,
        "lo0 discard on icmp-type 3 must filter after host-inbound admit"
    );
    assert_eq!(
        c4.policy_denied_packets, 0,
        "lo0 discard is not a policy deny"
    );

    let mut c6 = BatchCounters::default();
    assert_eq!(
        eval_flowless(&fw_discard, &v6_frame, v6_meta, &v6_flow, &mut c6),
        FlowlessLocalVerdict::Filtered,
        "lo0 discard on icmpv6-type 2 must filter after host-inbound admit"
    );
    assert_eq!(
        c6.policy_denied_packets, 0,
        "lo0 discard is not a policy deny"
    );

    // (b) `to-zone junos-host` deny runs after host-inbound admit and credits
    //     `policy_denied_packets`. Exercise an `icmp-type`-constrained rule so
    //     `packet_icmp` is non-vacuously proven for matching verified ICMP,
    //     non-matching verified ICMP, and fail-closed `!icmp_l4_verified`.
    let mut fw_junos_host = fw_zone(&["ssh"], &[], &[]);
    let zone_map: rustc_hash::FxHashMap<String, u32> =
        [("wan".to_string(), ZONE)].into_iter().collect();
    fw_junos_host.policy = crate::policy::parse_policy_state(
        "permit",
        &[crate::PolicyRuleSnapshot {
            name: "deny-host-icmp-type3".into(),
            from_zone: "wan".into(),
            to_zone: crate::policy::JUNOS_HOST_ZONE_NAME.into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["icmp-frag-needed".into()],
            application_terms: vec![crate::PolicyApplicationSnapshot {
                name: "icmp-frag-needed".into(),
                protocol: "icmp".into(),
                icmp_type: Some(3),
                icmp_code: Some(4),
                ..Default::default()
            }],
            action: "deny".into(),
            ..Default::default()
        }],
        &zone_map,
    );
    let mut c_pol = BatchCounters::default();
    assert_eq!(
        eval_flowless(&fw_junos_host, &v4_frame, v4_meta, &v4_flow, &mut c_pol),
        FlowlessLocalVerdict::Filtered,
        "to-zone junos-host icmp-type 3/4 deny must drop admitted ICMPv4 3/4"
    );
    assert_eq!(c_pol.policy_denied_packets, 1);

    // Non-matching verified ICMPv4 error (type 11/0) misses the type-3/4 deny.
    let (v4_t11_frame, v4_t11_meta) =
        build_v4_icmp_frame(SRC_V4, DST_V4, 0, 11, 0, &[0, 0, 0, 0, 0x05, 0x78]);
    let mut c_t11 = BatchCounters::default();
    assert_eq!(
        eval_flowless(
            &fw_junos_host,
            &v4_t11_frame,
            v4_t11_meta,
            &v4_flow,
            &mut c_t11
        ),
        FlowlessLocalVerdict::Deliver,
        "verified ICMPv4 type 11/0 must not match icmp-type 3/4 junos-host deny"
    );
    assert_eq!(c_t11.policy_denied_packets, 0);

    // Unverified (`!l4_present`) ICMPv4 carrying forged `icmp_type: 11, code: 0`
    // on an `any-service` zone passes `packet_icmp = None` and fails CLOSED
    // against `deny-host-icmp-type3` via #6465/#10673 `FragmentDenyOverlap`
    // (leaking `Some((11, 0))` would bypass the deny rule and return Deliver).
    let mut fw_any_pol = fw_zone(&["any-service"], &[], &[]);
    fw_any_pol.policy = fw_junos_host.policy.clone();
    let mut c_unverified = BatchCounters::default();
    assert_eq!(
        flowless_local_delivery_verdict(
            &fw_any_pol,
            None,
            TermMatchExtra {
                l4_present: false,
                is_fragment: true,
                icmp_type: 11,
                icmp_code: 0,
                ..Default::default()
            },
            &v4_flow,
            &v4_flow,
            crate::nat::NatDecision::default(),
            v4_meta,
            INGRESS_IF,
            ZONE,
            Some(ZONE),
            64,
            1_000,
            &mut c_unverified,
        ),
        FlowlessLocalVerdict::Filtered,
        "!icmp_l4_verified must pass packet_icmp = None so icmp-type deny fails closed (#10673)"
    );
    assert_eq!(c_unverified.policy_denied_packets, 1);

    // Symmetrically, on `permit icmp-type 3/4` followed by `deny any`, verified
    // ICMPv4 3/4 is permitted while `!icmp_l4_verified` carrying forged 3/4
    // fails closed on the permit term and hits `deny any` (Filtered).
    let mut fw_permit_then_deny = fw_zone(&["any-service"], &[], &[]);
    fw_permit_then_deny.policy = crate::policy::parse_policy_state(
        "permit",
        &[
            crate::PolicyRuleSnapshot {
                name: "permit-host-icmp-type3".into(),
                from_zone: "wan".into(),
                to_zone: crate::policy::JUNOS_HOST_ZONE_NAME.into(),
                source_addresses: vec!["any".into()],
                destination_addresses: vec!["any".into()],
                applications: vec!["icmp-frag-needed".into()],
                application_terms: vec![crate::PolicyApplicationSnapshot {
                    name: "icmp-frag-needed".into(),
                    protocol: "icmp".into(),
                    icmp_type: Some(3),
                    icmp_code: Some(4),
                    ..Default::default()
                }],
                action: "permit".into(),
                ..Default::default()
            },
            crate::PolicyRuleSnapshot {
                name: "deny-rest".into(),
                from_zone: "wan".into(),
                to_zone: crate::policy::JUNOS_HOST_ZONE_NAME.into(),
                source_addresses: vec!["any".into()],
                destination_addresses: vec!["any".into()],
                applications: vec!["any".into()],
                application_terms: Vec::new(),
                action: "deny".into(),
                ..Default::default()
            },
        ],
        &zone_map,
    );
    assert_eq!(
        eval_flowless(
            &fw_permit_then_deny,
            &v4_frame,
            v4_meta,
            &v4_flow,
            &mut BatchCounters::default()
        ),
        FlowlessLocalVerdict::Deliver,
        "verified ICMPv4 3/4 must match permit-host-icmp-type3"
    );
    let mut c_forged_permit = BatchCounters::default();
    assert_eq!(
        flowless_local_delivery_verdict(
            &fw_permit_then_deny,
            None,
            TermMatchExtra {
                l4_present: false,
                is_fragment: true,
                icmp_type: 3,
                icmp_code: 4,
                ..Default::default()
            },
            &v4_flow,
            &v4_flow,
            crate::nat::NatDecision::default(),
            v4_meta,
            INGRESS_IF,
            ZONE,
            Some(ZONE),
            64,
            1_000,
            &mut c_forged_permit,
        ),
        FlowlessLocalVerdict::Filtered,
        "!icmp_l4_verified carrying forged 3/4 must fail closed on permit-host-icmp-type3"
    );
    assert_eq!(c_forged_permit.policy_denied_packets, 1);

    // (c) Flowless non-fragmented UDP packet with synthetic (0, 0) ports on an
    //     `any-service` zone must NOT match a port-constrained `lo0` term
    //     (`destination-port-except 53 then discard`), because `ports_unknown`
    //     is armed for the flowless lo0 walk.
    let mut fw_lo0_port = fw_zone(&["any-service"], &[], &[]);
    fw_lo0_port.filter_state = crate::filter::parse_filter_state(
        &[crate::FirewallFilterSnapshot {
            name: "lo0-v4".into(),
            family: "inet".into(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "drop-non-dns-udp".into(),
                    protocols: vec!["udp".into()],
                    destination_ports_except: vec!["53".into()],
                    action: "discard".into(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "allow-rest".into(),
                    action: "accept".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }],
        &[],
        &[],
        "lo0-v4",
        "",
    )
    .expect("lo0 port filter compiles");
    let udp_flow = l3_flow_v4(PROTO_UDP, SRC_V4, DST_V4);
    let udp_meta = UserspaceDpMeta {
        ingress_ifindex: INGRESS_IF as u32,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: 36,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        ..UserspaceDpMeta::default()
    };
    let udp_extra = TermMatchExtra {
        l4_present: true,
        is_fragment: false,
        ..Default::default()
    };
    assert_eq!(
        flowless_local_delivery_verdict(
            &fw_lo0_port,
            None,
            udp_extra,
            &udp_flow,
            &udp_flow,
            crate::nat::NatDecision::default(),
            udp_meta,
            INGRESS_IF,
            ZONE,
            Some(ZONE),
            36,
            1_000,
            &mut BatchCounters::default(),
        ),
        FlowlessLocalVerdict::Deliver,
        "flowless synthetic (0, 0) ports must fail closed on lo0 destination-port-except"
    );
}

/// #19249 end-to-end worker test via `poll_binding_process_descriptor`:
/// native-GRE-decapped inner ICMPv4 (3/4, 11/0) and ICMPv6 (2/0, 1/0) errors
/// destined to `gr-0/0/0.0` on an `ssh`-only zone are admitted via the flowless
/// LocalDelivery gate and delivered verbatim to the `gr-0/0/0.0` tunnel channel
/// without creating any session; a non-first ICMPv4 fragment inner packet is
/// still denied (`HostInboundDeny`) and never delivered.
/// RED on revert: hardcoding `icmp_first_l4_byte = 0` drops all GRE inner
/// ICMP errors with `host_inbound_denied_packets == 1` and empty delivery rx.
#[test]
fn worker_gre_decapped_inner_icmp_errors_delivered_on_ssh_only_zone_19249() {
    let mut snapshot = gre_to_self_native_untagged_snapshot();
    // Add a local IPv6 address on gr-0/0/0.0 (ifindex 77) so both v4 and v6
    // inner ICMP errors resolve LocalDelivery to the tunnel interface.
    let gr_iface = snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 77)
        .expect("gr-0/0/0.0 interface");
    gr_iface.addresses.push(crate::InterfaceAddressSnapshot {
        family: "inet6".to_string(),
        address: "fd00:255::1/64".to_string(),
        scope: 0,
        ..Default::default()
    });
    let mut forwarding = build_forwarding_state(&snapshot);
    // Lock down every zone to `ssh`-only (no `ping`, no `any-service`).
    let zone_ids: Vec<u32> = forwarding.zone_id_to_name.keys().copied().collect();
    assert!(!zone_ids.is_empty());
    for id in zone_ids {
        forwarding
            .zone_host_inbound
            .insert(id, zone_host_inbound_from_tokens(&["ssh".to_string()], &[]));
    }
    // Underlay interface admits GRE so outer reaches native-GRE decap.
    let underlay_meta = gre_to_self_outer_meta(0, 64);
    let ingress_logical = crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
        &forwarding,
        underlay_meta.ingress_ifindex as i32,
        underlay_meta.ingress_vlan_id,
    )
    .expect("native VLAN 80 logical ifindex");
    forwarding.ifindex_host_inbound.insert(
        ingress_logical,
        zone_host_inbound_from_tokens(&["gre".to_string()], &[]),
    );

    let ha_state = txn_ha_state();
    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));

    let inner_v4_src = Ipv4Addr::new(10, 255, 0, 2);
    let inner_v4_dst = Ipv4Addr::new(10, 255, 0, 1);
    for (icmp_type, icmp_code, label) in [(3u8, 4u8, "v4-frag-needed"), (11u8, 0u8, "v4-time-ex")] {
        let inner = build_v4_icmp_packet(
            inner_v4_src,
            inner_v4_dst,
            0,
            icmp_type,
            icmp_code,
            &[0, 0, 0, 0, 0x05, 0x78],
        );
        let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
        let meta = gre_to_self_outer_meta(0, frame.len());
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (batch, dbg) = txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            &local_tunnel_deliveries,
        );
        assert_eq!(
            batch.host_inbound_denied_packets, 0,
            "#19249: GRE inner {label} must not be denied by host-inbound on ssh-only zone"
        );
        assert_eq!(dbg.host_inbound_deny, 0);
        assert_eq!(dbg.policy_deny, 0);
        assert_eq!(
            sessions.len(),
            0,
            "#3290: ICMP error must stay flowless (no fake session)"
        );
        let delivered = rx
            .try_recv()
            .unwrap_or_else(|e| panic!("#19249: GRE inner {label} must deliver to gr0 TUN: {e}"));
        assert_eq!(
            delivered, inner,
            "delivered GRE inner {label} bytes must match"
        );
    }

    let inner_v6_src: Ipv6Addr = "fd00:255::2".parse().unwrap();
    let inner_v6_dst: Ipv6Addr = "fd00:255::1".parse().unwrap();
    for (icmp_type, icmp_code, label) in [(2u8, 0u8, "v6-ptb"), (1u8, 0u8, "v6-dest-unreach")] {
        let inner = build_v6_icmp_packet(
            inner_v6_src,
            inner_v6_dst,
            None,
            icmp_type,
            icmp_code,
            &[0, 0, 0, 0, 0x05, 0x78],
        );
        let frame = build_gre_to_self_outer_frame_with_inner(0x86dd, &inner);
        let meta = gre_to_self_outer_meta(0, frame.len());
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (batch, dbg) = txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            &local_tunnel_deliveries,
        );
        assert_eq!(
            batch.host_inbound_denied_packets, 0,
            "#19249: GRE inner {label} must not be denied by host-inbound on ssh-only zone"
        );
        assert_eq!(dbg.host_inbound_deny, 0);
        assert_eq!(dbg.policy_deny, 0);
        assert_eq!(sessions.len(), 0);
        let delivered = rx
            .try_recv()
            .unwrap_or_else(|e| panic!("#19249: GRE inner {label} must deliver to gr0 TUN: {e}"));
        assert_eq!(
            delivered, inner,
            "delivered GRE inner {label} bytes must match"
        );
    }

    // Negative control: GRE-decapped non-first IPv4 ICMP fragment (offset != 0)
    // whose payload byte 0 == 3 must STILL fail closed (`HostInboundDeny`).
    let frag_inner = build_v4_icmp_packet(
        inner_v4_src,
        inner_v4_dst,
        0x0001,
        3,
        4,
        &[0, 0, 0, 0, 0x05, 0x78],
    );
    let frag_frame = build_gre_to_self_outer_frame_with_inner(0x0800, &frag_inner);
    let frag_meta = gre_to_self_outer_meta(0, frag_frame.len());
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    let (batch, dbg) = txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frag_frame,
        frag_meta,
        &local_tunnel_deliveries,
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "GRE-decapped non-first ICMPv4 fragment must be denied by host-inbound"
    );
    assert_eq!(dbg.host_inbound_deny, 1);
    assert!(
        rx.try_recv().is_err(),
        "denied non-first fragment must not be delivered to gr0 TUN"
    );
}

/// #19249 end-to-end worker test via `poll_binding_process_descriptor`:
/// (a) WireGuard-decapped inner ICMPv4 (3/4) and ICMPv6 (2/0) errors destined
///     to `wg0.0` on an `ssh`-only tunnel zone are admitted and delivered to
///     the `wg0` TUN channel without seeding a session;
/// (b) direct host-bound IPv6 ND (135) is admitted by default and denied under
///     `protocols ndp except`;
/// (c) direct host-bound ICMPv4 Router Solicitation (10) is admitted with
///     `protocols router-discovery` and denied without;
/// (d) direct host-bound non-first ICMPv4/ICMPv6 fragments fail closed.
#[test]
fn worker_wg_decapped_inner_icmp_errors_and_direct_nd_rd_19249() {
    let allowed: Vec<ipnet::IpNet> = vec![
        "10.123.0.0/24".parse().unwrap(),
        "fd00:123::/64".parse().unwrap(),
    ];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snap = wg_outer_mtu_snapshot();
    for z in &mut snap.zones {
        z.host_inbound_configured = true;
        z.host_inbound_system_services = vec!["ssh".to_string()];
        z.host_inbound_protocols.clear();
        z.host_inbound_protocols_except.clear();
    }
    // Add IPv6 addresses on reth0.80 (ifindex 12) and wg0.0 (ifindex 400).
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:db8:80::8/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.interfaces[1]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "fd00:123::1/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    snap.tunnel_endpoints[0].wg_peers[0].wg_allowed_ips =
        vec!["10.123.0.0/24".to_string(), "fd00:123::/64".to_string()];
    let mut forwarding = build_forwarding_state(&snap);
    let ep_id = *forwarding.wg_engines.keys().next().expect("wg endpoint");
    forwarding.wg_engines.insert(ep_id, Arc::new(resp));

    let ha_state = txn_ha_state();
    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(400, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));

    let build_wg_outer = |inner: &[u8]| -> (Vec<u8>, UserspaceDpMeta) {
        let mut wire = vec![0u8; 2048];
        let enc = init
            .try_encap(&rpub, inner, &mut wire)
            .expect("wg encap inner");
        let payload = &wire[..enc.len];
        let mut frame = Vec::new();
        write_eth_header(
            &mut frame,
            [0x02, 0xbf, 0x72, 0x00, 0x50, 0x08],
            [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
            80,
            0x0800,
        );
        let l3 = frame.len();
        let udp_len = (8 + payload.len()) as u16;
        let ip_len = 20 + udp_len;
        frame.extend_from_slice(&[0x45, 0x00]);
        frame.extend_from_slice(&ip_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 64, PROTO_UDP, 0, 0]);
        frame.extend_from_slice(&[203, 0, 113, 7]);
        frame.extend_from_slice(&[172, 16, 80, 8]);
        let ip_sum = checksum16(&frame[l3..l3 + 20]);
        frame[l3 + 10] = (ip_sum >> 8) as u8;
        frame[l3 + 11] = ip_sum as u8;
        frame.extend_from_slice(&51820u16.to_be_bytes());
        frame.extend_from_slice(&51820u16.to_be_bytes());
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(payload);
        let mut src_a = [0u8; 16];
        let mut dst_a = [0u8; 16];
        src_a[..4].copy_from_slice(&[203, 0, 113, 7]);
        dst_a[..4].copy_from_slice(&[172, 16, 80, 8]);
        let meta = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            ingress_ifindex: 12,
            ingress_vlan_id: 80,
            ingress_vlan_present: 1,
            l3_offset: 18,
            l4_offset: 38,
            payload_offset: 46,
            pkt_len: frame.len() as u16,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            flow_src_port: 51820,
            flow_dst_port: 51820,
            flow_src_addr: src_a,
            flow_dst_addr: dst_a,
            config_generation: 7,
            fib_generation: 9,
            ..UserspaceDpMeta::default()
        };
        (frame, meta)
    };

    // (a) WG inner ICMPv4 type 3 code 4 and ICMPv6 type 2 (PTB).
    let wg_inner_v4 = build_v4_icmp_packet(
        Ipv4Addr::new(10, 123, 0, 5),
        Ipv4Addr::new(10, 123, 0, 1),
        0,
        3,
        4,
        &[0, 0, 0, 0, 0x05, 0x00],
    );
    let wg_inner_v6 = build_v6_icmp_packet(
        "fd00:123::5".parse().unwrap(),
        "fd00:123::1".parse().unwrap(),
        None,
        2,
        0,
        &[0, 0, 0, 0, 0x05, 0x00],
    );
    for (label, inner) in [
        ("wg-inner-v4-ptb", &wg_inner_v4),
        ("wg-inner-v6-ptb", &wg_inner_v6),
    ] {
        let (frame, meta) = build_wg_outer(inner);
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let mut sessions = SessionTable::new();
        let (batch, dbg) = txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            &local_tunnel_deliveries,
        );
        assert_eq!(
            batch.host_inbound_denied_packets, 0,
            "#19249: {label} must be admitted on ssh-only tunnel zone"
        );
        assert_eq!(dbg.host_inbound_deny, 0);
        assert_eq!(dbg.policy_deny, 0);
        assert_eq!(sessions.len(), 0);
        let delivered = rx
            .try_recv()
            .unwrap_or_else(|e| panic!("#19249: {label} must deliver to wg0 TUN: {e}"));
        assert_eq!(&delivered, inner, "delivered {label} bytes must match");
    }

    // (b) Direct host-bound IPv6 ND (135 NS) to reth0.80 (2001:db8:80::8):
    //     admitted on ssh-only WAN zone, denied when `ndp except` is configured.
    let wan_v6_peer: Ipv6Addr = "2001:db8:80::1".parse().unwrap();
    let wan_v6_local: Ipv6Addr = "2001:db8:80::8".parse().unwrap();
    let build_vlan_v6 = |frag: Option<u16>, icmp_type: u8| -> (Vec<u8>, UserspaceDpMeta) {
        let (mut f, mut m) = build_v6_icmp_frame(
            wan_v6_peer,
            wan_v6_local,
            frag,
            icmp_type,
            0,
            &[0, 0, 0, 0, 0, 0],
        );
        f[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
        f.splice(12..12, [0x81, 0x00, 0x00, 0x50]);
        m.ingress_ifindex = 12;
        m.ingress_vlan_id = 80;
        m.ingress_vlan_present = 1;
        m.l3_offset += 4;
        m.l4_offset += 4;
        m.payload_offset += 4;
        m.pkt_len = f.len() as u16;
        (f, m)
    };
    let (nd_frame, nd_meta) = build_vlan_v6(None, 135);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let (batch_nd_ok, dbg_nd_ok) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &nd_frame,
        nd_meta,
        true,
    );
    assert_eq!(
        batch_nd_ok.host_inbound_denied_packets, 0,
        "#19249: direct IPv6 ND NS (135) must be admitted on ssh-only WAN zone"
    );
    assert_eq!(
        dbg_nd_ok.local, 1,
        "direct ND NS (135) must reach LocalDelivery"
    );
    assert_eq!(dbg_nd_ok.host_inbound_deny, 0);
    assert_eq!(dbg_nd_ok.policy_deny, 0);
    assert_eq!(sessions.len(), 0, "direct ND NS (135) must remain flowless");

    let wan_zone_id = forwarding.ifindex_to_zone_id[&12];
    let mut fw_ndp_except = forwarding.clone();
    fw_ndp_except.zone_host_inbound.insert(
        wan_zone_id,
        zone_host_inbound_from_tokens_except(&[], &["all".to_string()], &["ndp".to_string()]),
    );
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let (batch_nd_deny, dbg_nd_deny) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &fw_ndp_except,
        &ha_state,
        &nd_frame,
        nd_meta,
        true,
    );
    assert_eq!(
        batch_nd_deny.host_inbound_denied_packets, 1,
        "#15671/#19249: direct IPv6 ND NS (135) must be denied under `ndp except`"
    );
    assert_eq!(dbg_nd_deny.host_inbound_deny, 1);

    // (c) Direct host-bound ICMPv4 Router Solicitation (10) to 172.16.80.8:
    //     denied on ssh-only WAN zone, admitted with `router-discovery`.
    let wan_v4_peer = Ipv4Addr::new(172, 16, 80, 1);
    let wan_v4_local = Ipv4Addr::new(172, 16, 80, 8);
    let build_vlan_v4 = |frag_off: u16, icmp_type: u8| -> (Vec<u8>, UserspaceDpMeta) {
        let (mut f, mut m) = build_v4_icmp_frame(
            wan_v4_peer,
            wan_v4_local,
            frag_off,
            icmp_type,
            0,
            &[0, 0, 0, 0, 0, 0],
        );
        f[0..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
        f.splice(12..12, [0x81, 0x00, 0x00, 0x50]);
        m.ingress_ifindex = 12;
        m.ingress_vlan_id = 80;
        m.ingress_vlan_present = 1;
        m.l3_offset += 4;
        m.l4_offset += 4;
        m.payload_offset += 4;
        m.pkt_len = f.len() as u16;
        (f, m)
    };
    let (rd_frame, rd_meta) = build_vlan_v4(0, 10);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let (batch_rd_deny, dbg_rd_deny) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &rd_frame,
        rd_meta,
        true,
    );
    assert_eq!(
        batch_rd_deny.host_inbound_denied_packets, 1,
        "direct ICMPv4 Router Solicitation (10) must be denied on ssh-only WAN zone"
    );
    assert_eq!(dbg_rd_deny.host_inbound_deny, 1);

    let mut fw_rd = forwarding.clone();
    fw_rd.zone_host_inbound.insert(
        wan_zone_id,
        zone_host_inbound_from_tokens(&[], &["router-discovery".to_string()]),
    );
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let (batch_rd_ok, dbg_rd_ok) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &fw_rd,
        &ha_state,
        &rd_frame,
        rd_meta,
        true,
    );
    assert_eq!(
        batch_rd_ok.host_inbound_denied_packets, 0,
        "#19249: direct ICMPv4 Router Solicitation (10) must be admitted with router-discovery"
    );
    assert_eq!(
        dbg_rd_ok.local, 1,
        "direct RD (10) must reach LocalDelivery"
    );
    assert_eq!(dbg_rd_ok.host_inbound_deny, 0);
    assert_eq!(dbg_rd_ok.policy_deny, 0);
    assert_eq!(sessions.len(), 0, "direct RD (10) must remain flowless");

    // (d) Direct non-first IPv4 & IPv6 ICMP fragments still fail closed.
    let (v4_frag_frame, v4_frag_meta) = build_vlan_v4(0x0001, 3);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let (batch_v4_frag, dbg_v4_frag) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &v4_frag_frame,
        v4_frag_meta,
        true,
    );
    assert_eq!(
        batch_v4_frag.host_inbound_denied_packets, 1,
        "direct non-first IPv4 ICMP fragment must fail closed"
    );
    assert_eq!(dbg_v4_frag.host_inbound_deny, 1);

    let (v6_frag_frame, v6_frag_meta) = build_vlan_v6(Some(0x0008), 2);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let (batch_v6_frag, dbg_v6_frag) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &v6_frag_frame,
        v6_frag_meta,
        true,
    );
    assert_eq!(
        batch_v6_frag.host_inbound_denied_packets, 1,
        "direct non-first IPv6 ICMPv6 fragment must fail closed"
    );
    assert_eq!(dbg_v6_frag.host_inbound_deny, 1);
}
