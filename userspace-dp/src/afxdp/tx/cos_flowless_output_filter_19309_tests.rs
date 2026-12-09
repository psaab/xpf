//! #19309: flowless transit packets (non-first IPv4/IPv6 fragments, non-query
//! ICMP/ICMPv6 errors, short-declared TCP/UDP) must honor the egress
//! `output_filter`'s `then forwarding-class`, `then dscp`, and three-color
//! policer DSCP remark on BOTH the live (`resolve_cos_tx_selection_at_prenat`,
//! `defer_side_effects`) and cached (`cached_cos_tx_selection_flowless`)
//! flowless arms, with output-overriding-input precedence and port-bearing
//! terms failing closed (`ports_unknown = true`).

use super::*;
use crate::afxdp::forward_request::build_live_forward_request_from_frame;
use crate::afxdp::frame::apply_dscp_rewrite_to_frame;
use crate::afxdp::neighbor_dispatch::retry_pending_neigh;
use crate::filter::{
    ColorTreatment, TermMatchExtra, ThreeColorPolicerRuntime, ThreeColorPolicerState,
    ThreeColorTreatments,
};
use crate::{
    ClassOfServiceSnapshot, CoSDSCPClassifierEntrySnapshot, CoSDSCPClassifierSnapshot,
    CoSDSCPRewriteRuleEntrySnapshot, CoSDSCPRewriteRuleSnapshot, CoSForwardingClassSnapshot,
    CoSSchedulerMapEntrySnapshot, CoSSchedulerMapSnapshot, CoSSchedulerSnapshot, ConfigSnapshot,
    FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceSnapshot, ThreeColorPolicerSnapshot,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

const INGRESS_IF: i32 = 101;
const EGRESS_IF: i32 = 202;

fn three_class_cos_snapshot() -> ClassOfServiceSnapshot {
    ClassOfServiceSnapshot {
        forwarding_classes: vec![
            CoSForwardingClassSnapshot {
                name: "best-effort".into(),
                queue: 0,
            },
            CoSForwardingClassSnapshot {
                name: "expedited-forwarding".into(),
                queue: 1,
            },
            CoSForwardingClassSnapshot {
                name: "assured-forwarding".into(),
                queue: 2,
            },
        ],
        schedulers: vec![
            CoSSchedulerSnapshot {
                name: "be-sched".into(),
                priority: "low".into(),
                transmit_rate_bytes: 5_000_000,
                buffer_size_bytes: 128_000,
                ..Default::default()
            },
            CoSSchedulerSnapshot {
                name: "ef-sched".into(),
                priority: "strict-high".into(),
                transmit_rate_bytes: 3_000_000,
                buffer_size_bytes: 128_000,
                ..Default::default()
            },
            CoSSchedulerSnapshot {
                name: "af-sched".into(),
                priority: "medium-high".into(),
                transmit_rate_bytes: 2_000_000,
                buffer_size_bytes: 128_000,
                ..Default::default()
            },
        ],
        scheduler_maps: vec![CoSSchedulerMapSnapshot {
            name: "wan-map".into(),
            entries: vec![
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "best-effort".into(),
                    scheduler: "be-sched".into(),
                },
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "expedited-forwarding".into(),
                    scheduler: "ef-sched".into(),
                },
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "assured-forwarding".into(),
                    scheduler: "af-sched".into(),
                },
            ],
        }],
        ..Default::default()
    }
}

fn v4_flowless_meta(dst: [u8; 4], protocol: u8, dscp: u8) -> UserspaceDpMeta {
    let mut flow_src_addr = [0u8; 16];
    flow_src_addr[..4].copy_from_slice(&[10, 0, 61, 10]);
    let mut flow_dst_addr = [0u8; 16];
    flow_dst_addr[..4].copy_from_slice(&dst);
    UserspaceDpMeta {
        ingress_ifindex: INGRESS_IF as u32,
        addr_family: libc::AF_INET as u8,
        protocol,
        dscp,
        pkt_len: 128,
        flow_src_addr,
        flow_dst_addr,
        ..UserspaceDpMeta::default()
    }
}

fn v4_l3_key(dst: [u8; 4], protocol: u8) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::from(dst)),
        src_port: 0,
        dst_port: 0,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn v6_src() -> Ipv6Addr {
    "2001:db8:61::10".parse().expect("valid v6 src")
}

fn v6_dst_match() -> Ipv6Addr {
    "2001:db8:80::200".parse().expect("valid v6 dst")
}

fn v6_dst_miss() -> Ipv6Addr {
    "2001:db8:80::201".parse().expect("valid v6 miss dst")
}

fn v6_flowless_meta(dst: Ipv6Addr, protocol: u8, dscp: u8) -> UserspaceDpMeta {
    UserspaceDpMeta {
        ingress_ifindex: INGRESS_IF as u32,
        addr_family: libc::AF_INET6 as u8,
        protocol,
        dscp,
        pkt_len: 128,
        flow_src_addr: v6_src().octets(),
        flow_dst_addr: dst.octets(),
        ..UserspaceDpMeta::default()
    }
}

fn v6_l3_key(dst: Ipv6Addr, protocol: u8) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol,
        src_ip: IpAddr::V6(v6_src()),
        dst_ip: IpAddr::V6(dst),
        src_port: 0,
        dst_port: 0,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn non_first_frag_extra() -> TermMatchExtra<'static> {
    TermMatchExtra {
        is_fragment: true,
        l4_present: false,
        ..Default::default()
    }
}

fn icmp_error_extra(icmp_type: u8, icmp_code: u8) -> TermMatchExtra<'static> {
    TermMatchExtra {
        is_fragment: false,
        l4_present: true,
        icmp_type,
        icmp_code,
        ..Default::default()
    }
}

fn base_interfaces(
    in_v4: &str,
    out_v4: &str,
    in_v6: &str,
    out_v6: &str,
) -> Vec<InterfaceSnapshot> {
    vec![
        InterfaceSnapshot {
            name: "reth1.0".into(),
            ifindex: INGRESS_IF,
            parent_ifindex: 5,
            vlan_id: 0,
            hardware_addr: "02:bf:72:00:61:01".into(),
            filter_input_v4: in_v4.into(),
            filter_input_v6: in_v6.into(),
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "reth0.0".into(),
            ifindex: EGRESS_IF,
            hardware_addr: "02:bf:72:00:80:08".into(),
            cos_shaping_rate_bytes_per_sec: 10_000_000,
            cos_shaping_burst_bytes: 256_000,
            cos_scheduler_map: "wan-map".into(),
            filter_output_v4: out_v4.into(),
            filter_output_v6: out_v6.into(),
            ..Default::default()
        },
    ]
}

fn build_ipv4_non_first_frag_wire_bytes(
    src: [u8; 4],
    dst: [u8; 4],
    dscp: u8,
    ecn: u8,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(14 + 28);
    buf.extend_from_slice(&[
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, // dst MAC
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
        0x08, 0x00, // IPv4
    ]);
    let tos = ((dscp & 0x3f) << 2) | (ecn & 0x03);
    let total_len: u16 = 28;
    // Flags/frag-offset: non-first fragment offset = 185 (0x00b9), MF = 0.
    let mut ip = [
        0x45,
        tos,
        (total_len >> 8) as u8,
        total_len as u8,
        0x12,
        0x34,
        0x00,
        0xb9,
        64,
        PROTO_TCP,
        0x00,
        0x00,
        src[0],
        src[1],
        src[2],
        src[3],
        dst[0],
        dst[1],
        dst[2],
        dst[3],
    ];
    let csum = crate::afxdp::checksum16(&ip);
    ip[10] = (csum >> 8) as u8;
    ip[11] = csum as u8;
    buf.extend_from_slice(&ip);
    buf.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]);
    buf
}

fn build_ipv6_non_first_frag_wire_bytes(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    dscp: u8,
    ecn: u8,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(14 + 40 + 8 + 8);
    buf.extend_from_slice(&[
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, // dst MAC
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
        0x86, 0xdd, // IPv6
    ]);
    let tc = ((dscp & 0x3f) << 2) | (ecn & 0x03);
    buf.extend_from_slice(&[
        0x60 | (tc >> 4),
        ((tc & 0x0f) << 4) | 0x0a, // preserve non-zero flow label nibble 0xa
        0xbc,
        0xde,
        0x00,
        16, // payload len: 8-byte frag hdr + 8-byte payload
        44, // Next Header: Fragment
        64, // Hop Limit
    ]);
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    // Fragment extension header: next_hdr=TCP(6), reserved=0, offset=185<<3 (0x05c8), id=0x01020304
    buf.extend_from_slice(&[PROTO_TCP, 0x00, 0x05, 0xc8, 0x01, 0x02, 0x03, 0x04]);
    buf.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]);
    buf
}

fn build_ipv4_icmp_dest_unreach_wire_bytes(
    src: [u8; 4],
    dst: [u8; 4],
    dscp: u8,
    ecn: u8,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(14 + 20 + 8 + 20);
    buf.extend_from_slice(&[
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, // dst MAC
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
        0x08, 0x00, // IPv4
    ]);
    let tos = ((dscp & 0x3f) << 2) | (ecn & 0x03);
    let total_len: u16 = 20 + 8 + 20;
    let mut ip = [
        0x45,
        tos,
        (total_len >> 8) as u8,
        total_len as u8,
        0x22,
        0x33,
        0x00,
        0x00,
        64,
        PROTO_ICMP,
        0x00,
        0x00,
        src[0],
        src[1],
        src[2],
        src[3],
        dst[0],
        dst[1],
        dst[2],
        dst[3],
    ];
    let csum = crate::afxdp::checksum16(&ip);
    ip[10] = (csum >> 8) as u8;
    ip[11] = csum as u8;
    buf.extend_from_slice(&ip);
    // ICMP Destination Unreachable (type 3, code 4, next-hop MTU 1400) + 20-byte inner stub.
    buf.extend_from_slice(&[3, 4, 0x00, 0x00, 0x00, 0x00, 0x05, 0x78]);
    buf.extend_from_slice(&[0u8; 20]);
    buf
}

fn build_ipv6_icmpv6_ptb_wire_bytes(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    dscp: u8,
    ecn: u8,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(14 + 40 + 8 + 40);
    buf.extend_from_slice(&[
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, // dst MAC
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
        0x86, 0xdd, // IPv6
    ]);
    let tc = ((dscp & 0x3f) << 2) | (ecn & 0x03);
    buf.extend_from_slice(&[
        0x60 | (tc >> 4),
        ((tc & 0x0f) << 4) | 0x05, // preserve non-zero flow label nibble 0x5
        0x12,
        0x34,
        0x00,
        48, // payload len: 8-byte ICMPv6 PTB + 40-byte inner stub
        PROTO_ICMPV6,
        64, // Hop Limit
    ]);
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    // ICMPv6 Packet Too Big (type 2, code 0, MTU 1280) + 40-byte inner stub.
    buf.extend_from_slice(&[2, 0, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00]);
    buf.extend_from_slice(&[0u8; 40]);
    buf
}

#[test]
fn flowless_ipv4_non_first_frag_applies_output_filter_fc_and_dscp_19309() {
    let snapshot = ConfigSnapshot {
        interfaces: base_interfaces("", "out-l3-cos", "", ""),
        filters: vec![FirewallFilterSnapshot {
            name: "out-l3-cos".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "mark-ef".into(),
                destination_addresses: vec!["172.16.80.200/32".into()],
                destination_constrained: true,
                protocols: vec!["tcp".into()],
                action: "accept".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(46),
                ..Default::default()
            }],
            ..Default::default()
        }],
        class_of_service: Some(three_class_cos_snapshot()),
        ..Default::default()
    };
    let forwarding = build_forwarding_state(&snapshot);
    let meta = v4_flowless_meta([172, 16, 80, 200], PROTO_TCP, 0);
    let wire = v4_l3_key([172, 16, 80, 200], PROTO_TCP);

    let live = resolve_cos_tx_selection_at_prenat(
        &forwarding,
        EGRESS_IF,
        meta,
        None,
        None,
        non_first_frag_extra(),
        1_000_000_000,
        Some(&wire),
        Some(&wire),
    );
    assert!(!live.drop);
    assert_eq!(
        live.queue_id,
        Some(1),
        "#19309: live flowless IPv4 non-first frag must honor output filter forwarding-class"
    );
    assert_eq!(
        live.dscp_rewrite,
        Some(46),
        "#19309: live flowless IPv4 non-first frag must honor output filter dscp rewrite"
    );

    // Wire DSCP rewrite actually mutates the outgoing IPv4 fragment header,
    // preserves non-zero ECN bits (ECT(0) = 0b10), and keeps checksum valid.
    let mut wire_bytes =
        build_ipv4_non_first_frag_wire_bytes([10, 0, 61, 10], [172, 16, 80, 200], 0, 0b10);
    apply_dscp_rewrite_to_frame(&mut wire_bytes, live.dscp_rewrite.expect("dscp"))
        .expect("rewrite");
    assert_eq!(wire_bytes[14 + 1] >> 2, 46, "IPv4 wire DSCP updated to 46");
    assert_eq!(
        wire_bytes[14 + 1] & 0x03,
        0b10,
        "IPv4 non-first frag ECN bits (ECT(0)) must be preserved"
    );
    assert_eq!(
        crate::afxdp::checksum16(&wire_bytes[14..34]),
        0,
        "IPv4 header checksum remains valid after DSCP rewrite"
    );

    let cached = cached_cos_tx_selection_flowless(&forwarding, EGRESS_IF, meta, &wire, Some(&wire));
    assert!(!cached.drop);
    assert_eq!(
        cached.queue_id,
        Some(1),
        "#19309: cached flowless IPv4 non-first frag must honor output filter forwarding-class"
    );
    assert_eq!(
        cached.filter_dscp_rewrite,
        Some(46),
        "#19309: cached flowless filter_dscp_rewrite must reflect output filter dscp"
    );
    assert_eq!(cached.dscp_rewrite, Some(46));
    assert_eq!(cached.filter_class_queue_id, Some(1));

    // Negative control: unmatched destination stays on default queue 0 with no rewrite.
    let miss_meta = v4_flowless_meta([172, 16, 80, 201], PROTO_TCP, 0);
    let miss_wire = v4_l3_key([172, 16, 80, 201], PROTO_TCP);
    let miss_live = resolve_cos_tx_selection_at_prenat(
        &forwarding,
        EGRESS_IF,
        miss_meta,
        None,
        None,
        non_first_frag_extra(),
        1_000_000_000,
        Some(&miss_wire),
        Some(&miss_wire),
    );
    assert_eq!(miss_live.queue_id, Some(0));
    assert_eq!(miss_live.dscp_rewrite, None);
    let miss_cached =
        cached_cos_tx_selection_flowless(&forwarding, EGRESS_IF, miss_meta, &miss_wire, Some(&miss_wire));
    assert_eq!(miss_cached.queue_id, Some(0));
    assert_eq!(miss_cached.dscp_rewrite, None);
}

#[test]
fn flowless_ipv6_non_first_frag_applies_output_filter_fc_and_dscp_19309() {
    let snapshot = ConfigSnapshot {
        interfaces: base_interfaces("", "", "", "out-v6-l3-cos"),
        filters: vec![FirewallFilterSnapshot {
            name: "out-v6-l3-cos".into(),
            family: "inet6".into(),
            terms: vec![FirewallTermSnapshot {
                name: "mark-v6-ef".into(),
                destination_addresses: vec!["2001:db8:80::200/128".into()],
                destination_constrained: true,
                protocols: vec!["tcp".into()],
                action: "accept".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(46),
                ..Default::default()
            }],
            ..Default::default()
        }],
        class_of_service: Some(three_class_cos_snapshot()),
        ..Default::default()
    };
    let forwarding = build_forwarding_state(&snapshot);
    let meta = v6_flowless_meta(v6_dst_match(), PROTO_TCP, 0);
    let wire = v6_l3_key(v6_dst_match(), PROTO_TCP);

    let live = resolve_cos_tx_selection_at_prenat(
        &forwarding,
        EGRESS_IF,
        meta,
        None,
        None,
        non_first_frag_extra(),
        1_000_000_000,
        Some(&wire),
        Some(&wire),
    );
    assert!(!live.drop);
    assert_eq!(
        live.queue_id,
        Some(1),
        "#19309: live flowless IPv6 non-first frag must honor output filter forwarding-class"
    );
    assert_eq!(
        live.dscp_rewrite,
        Some(46),
        "#19309: live flowless IPv6 non-first frag must honor output filter dscp rewrite"
    );

    let mut wire_bytes = build_ipv6_non_first_frag_wire_bytes(v6_src(), v6_dst_match(), 0, 0b11);
    apply_dscp_rewrite_to_frame(&mut wire_bytes, live.dscp_rewrite.expect("dscp"))
        .expect("rewrite");
    let tc = ((wire_bytes[14] & 0x0f) << 4) | (wire_bytes[15] >> 4);
    assert_eq!(tc >> 2, 46, "IPv6 wire DSCP updated to 46");
    assert_eq!(
        tc & 0x03,
        0b11,
        "IPv6 non-first frag ECN bits (CE) must be preserved"
    );
    assert_eq!(
        (wire_bytes[15] & 0x0f, wire_bytes[16], wire_bytes[17]),
        (0x0a, 0xbc, 0xde),
        "IPv6 non-first frag flow label must be preserved"
    );

    let cached = cached_cos_tx_selection_flowless(&forwarding, EGRESS_IF, meta, &wire, Some(&wire));
    assert!(!cached.drop);
    assert_eq!(cached.queue_id, Some(1));
    assert_eq!(cached.filter_dscp_rewrite, Some(46));
    assert_eq!(cached.dscp_rewrite, Some(46));
    assert_eq!(cached.filter_class_queue_id, Some(1));

    let miss_meta = v6_flowless_meta(v6_dst_miss(), PROTO_TCP, 0);
    let miss_wire = v6_l3_key(v6_dst_miss(), PROTO_TCP);
    let miss_live = resolve_cos_tx_selection_at_prenat(
        &forwarding,
        EGRESS_IF,
        miss_meta,
        None,
        None,
        non_first_frag_extra(),
        1_000_000_000,
        Some(&miss_wire),
        Some(&miss_wire),
    );
    assert_eq!(miss_live.queue_id, Some(0));
    assert_eq!(miss_live.dscp_rewrite, None);
}

#[test]
fn flowless_icmp_and_icmpv6_errors_apply_output_filter_fc_and_dscp_19309() {
    let snapshot = ConfigSnapshot {
        interfaces: base_interfaces("", "out-icmp-v4", "", "out-icmp-v6"),
        filters: vec![
            FirewallFilterSnapshot {
                name: "out-icmp-v4".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "icmp-err-cos".into(),
                    protocols: vec!["icmp".into()],
                    destination_addresses: vec!["172.16.80.200/32".into()],
                    destination_constrained: true,
                    action: "accept".into(),
                    forwarding_class: "expedited-forwarding".into(),
                    dscp_rewrite: Some(34),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "out-icmp-v6".into(),
                family: "inet6".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "icmp6-err-cos".into(),
                    protocols: vec!["icmpv6".into()],
                    destination_addresses: vec!["2001:db8:80::200/128".into()],
                    destination_constrained: true,
                    action: "accept".into(),
                    forwarding_class: "assured-forwarding".into(),
                    dscp_rewrite: Some(26),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        class_of_service: Some(three_class_cos_snapshot()),
        ..Default::default()
    };
    let forwarding = build_forwarding_state(&snapshot);

    // IPv4 ICMP Destination Unreachable (type 3, code 4)
    let v4_meta = v4_flowless_meta([172, 16, 80, 200], PROTO_ICMP, 0);
    let v4_wire = v4_l3_key([172, 16, 80, 200], PROTO_ICMP);
    let v4_live = resolve_cos_tx_selection_at_prenat(
        &forwarding,
        EGRESS_IF,
        v4_meta,
        None,
        None,
        icmp_error_extra(3, 4),
        1_000_000_000,
        Some(&v4_wire),
        Some(&v4_wire),
    );
    assert_eq!(v4_live.queue_id, Some(1));
    assert_eq!(v4_live.dscp_rewrite, Some(34));
    let mut v4_icmp_bytes =
        build_ipv4_icmp_dest_unreach_wire_bytes([10, 0, 61, 10], [172, 16, 80, 200], 0, 0b01);
    apply_dscp_rewrite_to_frame(&mut v4_icmp_bytes, v4_live.dscp_rewrite.expect("v4 icmp dscp"))
        .expect("v4 icmp rewrite");
    assert_eq!(v4_icmp_bytes[14 + 1] >> 2, 34, "IPv4 ICMP error wire DSCP updated to 34");
    assert_eq!(
        v4_icmp_bytes[14 + 1] & 0x03,
        0b01,
        "IPv4 ICMP error ECN bits (ECT(1)) must be preserved"
    );
    assert_eq!(
        crate::afxdp::checksum16(&v4_icmp_bytes[14..34]),
        0,
        "IPv4 ICMP error header checksum remains valid after DSCP rewrite"
    );
    let v4_cached =
        cached_cos_tx_selection_flowless(&forwarding, EGRESS_IF, v4_meta, &v4_wire, Some(&v4_wire));
    assert_eq!(v4_cached.queue_id, Some(1));
    assert_eq!(v4_cached.dscp_rewrite, Some(34));

    // IPv6 ICMPv6 Packet Too Big (type 2, code 0)
    let v6_meta = v6_flowless_meta(v6_dst_match(), PROTO_ICMPV6, 0);
    let v6_wire = v6_l3_key(v6_dst_match(), PROTO_ICMPV6);
    let v6_live = resolve_cos_tx_selection_at_prenat(
        &forwarding,
        EGRESS_IF,
        v6_meta,
        None,
        None,
        icmp_error_extra(2, 0),
        1_000_000_000,
        Some(&v6_wire),
        Some(&v6_wire),
    );
    assert_eq!(v6_live.queue_id, Some(2));
    assert_eq!(v6_live.dscp_rewrite, Some(26));
    let mut v6_icmp_bytes = build_ipv6_icmpv6_ptb_wire_bytes(v6_src(), v6_dst_match(), 0, 0b10);
    apply_dscp_rewrite_to_frame(&mut v6_icmp_bytes, v6_live.dscp_rewrite.expect("v6 icmp dscp"))
        .expect("v6 icmp rewrite");
    let v6_tc = ((v6_icmp_bytes[14] & 0x0f) << 4) | (v6_icmp_bytes[15] >> 4);
    assert_eq!(v6_tc >> 2, 26, "IPv6 ICMPv6 PTB wire DSCP updated to 26");
    assert_eq!(
        v6_tc & 0x03,
        0b10,
        "IPv6 ICMPv6 PTB ECN bits (ECT(0)) must be preserved"
    );
    assert_eq!(
        (v6_icmp_bytes[15] & 0x0f, v6_icmp_bytes[16], v6_icmp_bytes[17]),
        (0x05, 0x12, 0x34),
        "IPv6 ICMPv6 PTB flow label must be preserved"
    );
    let v6_cached =
        cached_cos_tx_selection_flowless(&forwarding, EGRESS_IF, v6_meta, &v6_wire, Some(&v6_wire));
    assert_eq!(v6_cached.queue_id, Some(2));
    assert_eq!(v6_cached.dscp_rewrite, Some(26));
}

#[test]
fn flowless_output_filter_precedence_over_input_filter_19309() {
    // Case A: both input and output filters set fc + dscp -> output wins on live & cached.
    let snapshot_both = ConfigSnapshot {
        interfaces: base_interfaces("in-l3", "out-l3", "", ""),
        filters: vec![
            FirewallFilterSnapshot {
                name: "in-l3".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "in-af".into(),
                    source_addresses: vec!["10.0.61.0/24".into()],
                    source_constrained: true,
                    action: "accept".into(),
                    forwarding_class: "assured-forwarding".into(),
                    dscp_rewrite: Some(18),
                    ..Default::default()
                }],
                ..Default::default()
            },
            FirewallFilterSnapshot {
                name: "out-l3".into(),
                family: "inet".into(),
                terms: vec![FirewallTermSnapshot {
                    name: "out-ef".into(),
                    destination_addresses: vec!["172.16.80.200/32".into()],
                    destination_constrained: true,
                    action: "accept".into(),
                    forwarding_class: "expedited-forwarding".into(),
                    dscp_rewrite: Some(46),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        class_of_service: Some(three_class_cos_snapshot()),
        ..Default::default()
    };
    let forwarding = build_forwarding_state(&snapshot_both);
    let meta = v4_flowless_meta([172, 16, 80, 200], PROTO_TCP, 0);
    let wire = v4_l3_key([172, 16, 80, 200], PROTO_TCP);

    let live = resolve_cos_tx_selection_at_prenat(
        &forwarding,
        EGRESS_IF,
        meta,
        None,
        None,
        non_first_frag_extra(),
        1_000_000_000,
        Some(&wire),
        Some(&wire),
    );
    assert_eq!(live.queue_id, Some(1), "output fc overrides input fc (live)");
    assert_eq!(live.dscp_rewrite, Some(46), "output dscp overrides input dscp (live)");
    let cached = cached_cos_tx_selection_flowless(&forwarding, EGRESS_IF, meta, &wire, Some(&wire));
    assert_eq!(cached.queue_id, Some(1), "output fc overrides input fc (cached)");
    assert_eq!(cached.dscp_rewrite, Some(46), "output dscp overrides input dscp (cached)");
    assert_eq!(cached.filter_dscp_rewrite, Some(46));

    // Case B: output filter only counts/logs (sets neither fc nor dscp) -> input fc & dscp survive.
    let mut snapshot_out_count = snapshot_both.clone();
    snapshot_out_count.filters[1].terms[0].forwarding_class.clear();
    snapshot_out_count.filters[1].terms[0].dscp_rewrite = None;
    snapshot_out_count.filters[1].terms[0].count = "out-cnt".into();
    let forwarding_cnt = build_forwarding_state(&snapshot_out_count);
    let live_cnt = resolve_cos_tx_selection_at_prenat(
        &forwarding_cnt,
        EGRESS_IF,
        meta,
        None,
        None,
        non_first_frag_extra(),
        1_000_000_000,
        Some(&wire),
        Some(&wire),
    );
    assert_eq!(live_cnt.queue_id, Some(2), "count-only output preserves input fc (live)");
    assert_eq!(live_cnt.dscp_rewrite, Some(18), "count-only output preserves input dscp (live)");
    let cached_cnt =
        cached_cos_tx_selection_flowless(&forwarding_cnt, EGRESS_IF, meta, &wire, Some(&wire));
    assert_eq!(cached_cnt.queue_id, Some(2), "count-only output preserves input fc (cached)");
    assert_eq!(cached_cnt.dscp_rewrite, Some(18), "count-only output preserves input dscp (cached)");

    // Case C: output sets fc only (no dscp), input sets fc + dscp -> output fc wins, input dscp fills gap.
    let mut snapshot_out_fc_only = snapshot_both;
    snapshot_out_fc_only.filters[1].terms[0].dscp_rewrite = None;
    let forwarding_fc = build_forwarding_state(&snapshot_out_fc_only);
    let live_fc = resolve_cos_tx_selection_at_prenat(
        &forwarding_fc,
        EGRESS_IF,
        meta,
        None,
        None,
        non_first_frag_extra(),
        1_000_000_000,
        Some(&wire),
        Some(&wire),
    );
    assert_eq!(live_fc.queue_id, Some(1), "output fc wins over input fc (live)");
    assert_eq!(live_fc.dscp_rewrite, Some(18), "input dscp fills gap when output omits dscp (live)");
    let cached_fc =
        cached_cos_tx_selection_flowless(&forwarding_fc, EGRESS_IF, meta, &wire, Some(&wire));
    assert_eq!(cached_fc.queue_id, Some(1), "output fc wins over input fc (cached)");
    assert_eq!(cached_fc.dscp_rewrite, Some(18), "input dscp fills gap when output omits dscp (cached)");
}

#[test]
fn flowless_output_filter_fc_drives_cos_rewrite_rule_including_unmaterialized_19309() {
    // Ingress BA classifier maps DSCP 0 -> best-effort (rewrite-rule -> 0);
    // egress output filter elevates to expedited-forwarding (rewrite-rule -> 46)
    // with NO `then dscp`. Even when EF is unmaterialized on egress (clamped to
    // default queue 0), the final forwarding-class is EF so rewrite must be 46.
    let mut cos = three_class_cos_snapshot();
    cos.dscp_classifiers = vec![CoSDSCPClassifierSnapshot {
        name: "dscp-in".into(),
        entries: vec![CoSDSCPClassifierEntrySnapshot {
            forwarding_class: "best-effort".into(),
            loss_priority: "low".into(),
            dscp_values: vec![0],
        }],
    }];
    cos.dscp_rewrite_rules = vec![CoSDSCPRewriteRuleSnapshot {
        name: "dscp-out".into(),
        entries: vec![
            CoSDSCPRewriteRuleEntrySnapshot {
                forwarding_class: "best-effort".into(),
                loss_priority: "low".into(),
                dscp_value: 0,
            },
            CoSDSCPRewriteRuleEntrySnapshot {
                forwarding_class: "expedited-forwarding".into(),
                loss_priority: "low".into(),
                dscp_value: 46,
            },
        ],
    }];
    // Remove expedited-forwarding from egress scheduler-map so EF clamps to queue 0.
    cos.scheduler_maps[0]
        .entries
        .retain(|e| e.forwarding_class != "expedited-forwarding");

    let mut interfaces = base_interfaces("", "out-fc-only", "", "");
    interfaces[0].cos_dscp_classifier = "dscp-in".into();
    interfaces[1].cos_dscp_rewrite_rule = "dscp-out".into();

    let snapshot = ConfigSnapshot {
        interfaces,
        filters: vec![FirewallFilterSnapshot {
            name: "out-fc-only".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "elevate-ef".into(),
                destination_addresses: vec!["172.16.80.200/32".into()],
                destination_constrained: true,
                action: "accept".into(),
                forwarding_class: "expedited-forwarding".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        class_of_service: Some(cos),
        ..Default::default()
    };
    let forwarding = build_forwarding_state(&snapshot);
    let mut meta = v4_flowless_meta([172, 16, 80, 200], PROTO_TCP, 0);
    // Physical parent ifindex 5 resolves to logical unit reth1.0 (ifindex 101).
    meta.ingress_ifindex = 5;
    let wire = v4_l3_key([172, 16, 80, 200], PROTO_TCP);

    let live = resolve_cos_tx_selection_at_prenat(
        &forwarding,
        EGRESS_IF,
        meta,
        None,
        None,
        non_first_frag_extra(),
        1_000_000_000,
        Some(&wire),
        Some(&wire),
    );
    assert_eq!(live.queue_id, Some(0), "unmaterialized EF clamps to default queue 0");
    assert_eq!(
        live.dscp_rewrite,
        Some(46),
        "#19309/#14663: output filter EF must key rewrite-rule -> 46 (not BA BE -> 0)"
    );

    let cached = cached_cos_tx_selection_flowless(&forwarding, EGRESS_IF, meta, &wire, Some(&wire));
    assert_eq!(cached.queue_id, Some(0));
    assert_eq!(cached.dscp_rewrite, Some(46));
    assert_eq!(cached.filter_class_queue_id, Some(1));
    assert!(
        cached.filter_forwarding_class_fallback_pinned,
        "unmaterialized filter class must mark fallback_pinned on cached flowless"
    );
}

#[test]
fn flowless_output_three_color_policer_dscp_remark_applies_19309() {
    let snapshot = ConfigSnapshot {
        interfaces: base_interfaces("", "out-pol-remark", "", ""),
        filters: vec![FirewallFilterSnapshot {
            name: "out-pol-remark".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "policed".into(),
                destination_addresses: vec!["172.16.80.200/32".into()],
                destination_constrained: true,
                action: "accept".into(),
                policer: "remark-pol".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(46),
                ..Default::default()
            }],
            ..Default::default()
        }],
        three_color_policers: vec![ThreeColorPolicerSnapshot {
            name: "remark-pol".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 10,
            peak_or_excess_burst_bytes: 1_000,
            then_action: "loss-priority high".into(),
            ..Default::default()
        }],
        class_of_service: Some(three_class_cos_snapshot()),
        ..Default::default()
    };
    let mut forwarding = build_forwarding_state(&snapshot);
    // Replace the compiled policer runtime with one that remarks yellow/red to DSCP 12/10 (non-drop).
    let treatments = ThreeColorTreatments {
        green: ColorTreatment::default(),
        yellow: ColorTreatment::rewrite(12),
        red: ColorTreatment::rewrite(10),
    };
    let state = ThreeColorPolicerState::sr_tcm_with_treatments(1, 10, 10_000, true, treatments)
        .expect("valid srTCM");
    let rt = Arc::new(ThreeColorPolicerRuntime::new(99, "remark-pol".into(), state));
    if let Some(filter_arc) = forwarding.filter_state.iface_filter_out_v4_fast.get_mut(&EGRESS_IF) {
        let mut cloned = (**filter_arc).clone();
        cloned.terms[0].three_color_policer = Some(Arc::clone(&rt));
        *filter_arc = Arc::new(cloned);
    }

    let meta = v4_flowless_meta([172, 16, 80, 200], PROTO_TCP, 0);
    let wire = v4_l3_key([172, 16, 80, 200], PROTO_TCP);
    // pkt_len = 128 > CBS(10) and <= EBS(10_000) -> YELLOW -> policer remarks DSCP 12 (outranks term DSCP 46).
    let live = resolve_cos_tx_selection_at_prenat(
        &forwarding,
        EGRESS_IF,
        meta,
        None,
        None,
        non_first_frag_extra(),
        1_000_000_000,
        Some(&wire),
        Some(&wire),
    );
    assert!(!live.drop);
    assert_eq!(live.queue_id, Some(1));
    assert_eq!(
        live.dscp_rewrite,
        Some(12),
        "#19309: live flowless egress three-color policer remark must override term DSCP"
    );

    let cached = cached_cos_tx_selection_flowless(&forwarding, EGRESS_IF, meta, &wire, Some(&wire));
    assert_eq!(cached.queue_id, Some(1));
    assert_eq!(cached.filter_dscp_rewrite, Some(46));
    assert!(!cached.three_color_policers.is_empty());
    // Replaying the captured cached policers must also produce the yellow DSCP 12 remark.
    let replay = crate::filter::apply_cached_three_color_policers(
        &cached.three_color_policers,
        1_000_000_000,
        meta.pkt_len as u64,
    );
    assert!(!replay.drop);
    assert_eq!(
        replay.dscp_rewrite,
        Some(12),
        "#19309: cached flowless three-color policer replay must remark DSCP 12"
    );
}

#[test]
fn flowless_output_port_bearing_terms_fail_closed_19309() {
    // Evaluate positive port (`destination-port 0-1023`) and negated port
    // (`destination-port-except 22`) in SEPARATE single-term filters so neither
    // shadows the other: reverting `flowless_extra.ports_unknown = true` fails
    // BOTH cases independently on short-declared flowless TCP (`is_fragment ==
    // false` and caller `extra.ports_unknown == false`).
    let meta = v4_flowless_meta([172, 16, 80, 200], PROTO_TCP, 0);
    let wire = v4_l3_key([172, 16, 80, 200], PROTO_TCP);

    let cases = [
        (
            "positive-port-0-1023",
            FirewallTermSnapshot {
                name: "pos-port".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["0-1023".into()],
                action: "accept".into(),
                count: "pos-port-cnt".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(46),
                ..Default::default()
            },
        ),
        (
            "negated-port-except-22",
            FirewallTermSnapshot {
                name: "neg-port".into(),
                protocols: vec!["tcp".into()],
                destination_ports_except: vec!["22".into()],
                action: "accept".into(),
                count: "neg-port-cnt".into(),
                forwarding_class: "assured-forwarding".into(),
                dscp_rewrite: Some(18),
                ..Default::default()
            },
        ),
    ];

    for (label, term) in cases {
        let snapshot = ConfigSnapshot {
            interfaces: base_interfaces("", "out-port-cos", "", ""),
            filters: vec![FirewallFilterSnapshot {
                name: "out-port-cos".into(),
                family: "inet".into(),
                terms: vec![term],
                ..Default::default()
            }],
            class_of_service: Some(three_class_cos_snapshot()),
            ..Default::default()
        };
        let forwarding = build_forwarding_state(&snapshot);

        // Non-first fragment
        let frag_live = resolve_cos_tx_selection_at_prenat(
            &forwarding,
            EGRESS_IF,
            meta,
            None,
            None,
            non_first_frag_extra(),
            1_000_000_000,
            Some(&wire),
            Some(&wire),
        );
        assert_eq!(
            frag_live.queue_id,
            Some(0),
            "{label}: port term must not classify non-first frag"
        );
        assert_eq!(
            frag_live.dscp_rewrite, None,
            "{label}: port term must not remark non-first frag"
        );

        // Short-declared TCP (not a fragment; caller's extra has ports_unknown == false)
        let short_tcp_live = resolve_cos_tx_selection_at_prenat(
            &forwarding,
            EGRESS_IF,
            meta,
            None,
            None,
            TermMatchExtra::default(),
            1_000_000_000,
            Some(&wire),
            Some(&wire),
        );
        assert_eq!(
            short_tcp_live.queue_id,
            Some(0),
            "{label}: port term must fail closed on short-declared flowless TCP"
        );
        assert_eq!(
            short_tcp_live.dscp_rewrite, None,
            "{label}: port term must not remark short-declared flowless TCP"
        );

        crate::filter::flush_recorded_filter_counters();
        let filter = forwarding
            .filter_state
            .iface_filter_out_v4_fast
            .get(&EGRESS_IF)
            .expect("output filter");
        assert_eq!(
            filter.terms[0].counter.packets.load(Ordering::Relaxed),
            0,
            "{label}: port term counter must stay 0 on flowless packets"
        );

        let cached =
            cached_cos_tx_selection_flowless(&forwarding, EGRESS_IF, meta, &wire, Some(&wire));
        assert_eq!(
            cached.queue_id,
            Some(0),
            "{label}: cached portless evaluator must not classify flowless packet"
        );
        assert_eq!(
            cached.dscp_rewrite, None,
            "{label}: cached portless evaluator must not remark flowless packet"
        );
    }
}

#[test]
fn flowless_defer_side_effects_preserves_output_fc_dscp_and_handles_19309() {
    let snapshot = ConfigSnapshot {
        interfaces: base_interfaces("", "out-defer", "", ""),
        filters: vec![FirewallFilterSnapshot {
            name: "out-defer".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "defer-term".into(),
                destination_addresses: vec!["172.16.80.200/32".into()],
                destination_constrained: true,
                action: "accept".into(),
                count: "defer-cnt".into(),
                policer: "defer-pol".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(46),
                ..Default::default()
            }],
            ..Default::default()
        }],
        three_color_policers: vec![ThreeColorPolicerSnapshot {
            name: "defer-pol".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 10,
            peak_or_excess_burst_bytes: 10_000,
            then_action: "loss-priority high".into(),
            ..Default::default()
        }],
        class_of_service: Some(three_class_cos_snapshot()),
        ..Default::default()
    };
    let mut forwarding = build_forwarding_state(&snapshot);
    let treatments = ThreeColorTreatments {
        green: ColorTreatment::default(),
        yellow: ColorTreatment::rewrite(12),
        red: ColorTreatment::rewrite(10),
    };
    let state = ThreeColorPolicerState::sr_tcm_with_treatments(1, 10, 10_000, true, treatments)
        .expect("valid srTCM");
    let rt = Arc::new(ThreeColorPolicerRuntime::new(100, "defer-pol".into(), state));
    if let Some(filter_arc) = forwarding.filter_state.iface_filter_out_v4_fast.get_mut(&EGRESS_IF) {
        let mut cloned = (**filter_arc).clone();
        cloned.terms[0].three_color_policer = Some(Arc::clone(&rt));
        *filter_arc = Arc::new(cloned);
    }

    let meta = v4_flowless_meta([172, 16, 80, 200], PROTO_TCP, 0);
    let wire = v4_l3_key([172, 16, 80, 200], PROTO_TCP);

    let sel = resolve_cos_tx_selection_internal(
        &forwarding,
        EGRESS_IF,
        meta,
        None,
        None,
        non_first_frag_extra(),
        None,
        Some(&wire),
        Some(&wire),
        true,
    );
    assert!(!sel.drop);
    assert_eq!(sel.queue_id, Some(1));
    assert_eq!(sel.dscp_rewrite, Some(46));
    assert_eq!(sel.deferred_policer_dscp_rewrite, Some(46));
    assert!(
        !sel.filter_counters.is_empty(),
        "deferred walk must collect counter handle without inline increment"
    );
    assert!(
        !sel.three_color_policers.is_empty(),
        "deferred walk must collect three-color policer handle without inline metering"
    );
    crate::filter::flush_recorded_filter_counters();
    let filter = forwarding
        .filter_state
        .iface_filter_out_v4_fast
        .get(&EGRESS_IF)
        .expect("output filter");
    assert_eq!(
        filter.terms[0].counter.packets.load(Ordering::Relaxed),
        0,
        "defer_side_effects must not charge counter inline"
    );
    let before_snap = rt.status();
    assert_eq!(
        before_snap.green_packets + before_snap.yellow_packets + before_snap.red_packets,
        0,
        "defer_side_effects must not meter three-color policer inline"
    );

    // Settling deferred side effects charges counter + policer once and
    // upgrades provisional term DSCP 46 to metered yellow DSCP 12.
    let mut verdict = GeneratedReplyVerdict {
        drop: sel.drop,
        parse_error: false,
        cos_queue_id: sel.queue_id,
        dscp_rewrite: sel.dscp_rewrite,
        filter_log: sel.filter_log,
        filter_counters: sel.filter_counters,
        three_color_policers: sel.three_color_policers,
        packet_bytes: meta.pkt_len as u64,
        deferred_policer_dscp_rewrite: sel.deferred_policer_dscp_rewrite,
    };
    let dropped_on_settle = verdict.settle_deferred_side_effects(1_000_000_000);
    assert!(!dropped_on_settle);
    assert_eq!(
        verdict.dscp_rewrite,
        Some(12),
        "#19309: settled deferred yellow policer DSCP remark must outrank provisional term DSCP"
    );
    crate::filter::flush_recorded_filter_counters();
    assert_eq!(
        filter.terms[0].counter.packets.load(Ordering::Relaxed),
        1,
        "deferred settlement must record counter exactly once"
    );
    let after_snap = rt.status();
    assert_eq!(after_snap.yellow_packets, 1, "deferred settlement must meter yellow once");
}

#[test]
fn flowless_forward_request_applies_output_filter_fc_and_dscp_19309() {
    // End-to-end transit `build_live_forward_request_from_frame` for a
    // flowless IPv4 non-first fragment must set `cos_queue_id` and
    // `dscp_rewrite` from the egress output filter.
    let snapshot = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "reth0.0".into(),
            ifindex: 11,
            hardware_addr: "02:bf:72:00:80:08".into(),
            cos_shaping_rate_bytes_per_sec: 10_000_000,
            cos_shaping_burst_bytes: 256_000,
            cos_scheduler_map: "wan-map".into(),
            filter_output_v4: "out-fwd-l3".into(),
            ..Default::default()
        }],
        filters: vec![FirewallFilterSnapshot {
            name: "out-fwd-l3".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "mark-ef".into(),
                destination_addresses: vec!["172.16.80.200/32".into()],
                destination_constrained: true,
                protocols: vec!["tcp".into()],
                action: "accept".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(46),
                ..Default::default()
            }],
            ..Default::default()
        }],
        class_of_service: Some(three_class_cos_snapshot()),
        ..Default::default()
    };
    let forwarding = build_forwarding_state(&snapshot);
    let bindings = vec![BindingWorker::new_for_mirror_test(0, 0, 11, 0)];
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let ident = bindings[0].identity();
    let wire_bytes = build_ipv4_non_first_frag_wire_bytes([10, 0, 61, 10], [172, 16, 80, 200], 0, 0);
    let mut flow_src_addr = [0u8; 16];
    flow_src_addr[..4].copy_from_slice(&[10, 0, 61, 10]);
    let mut flow_dst_addr = [0u8; 16];
    flow_dst_addr[..4].copy_from_slice(&[172, 16, 80, 200]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 34,
        pkt_len: wire_bytes.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        flow_src_addr,
        flow_dst_addr,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 11,
            tx_ifindex: 11,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 1500,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    let req = build_live_forward_request_from_frame(
        &lookup,
        0,
        &ident,
        XdpDesc {
            addr: 0,
            len: wire_bytes.len() as u32,
            options: 0,
        },
        &wire_bytes,
        meta,
        &decision,
        &forwarding,
        None,
        None,
        false,
        1_000_000_000,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("flowless non-first frag must build forward request");
    assert_eq!(req.flow_key, None, "non-first frag stays flowless");
    assert_eq!(
        req.cos_queue_id,
        Some(1),
        "#19309: forward_request must apply output filter forwarding-class on flowless frag"
    );
    assert_eq!(
        req.dscp_rewrite,
        Some(46),
        "#19309: forward_request must apply output filter dscp rewrite on flowless frag"
    );
}

#[test]
fn flowless_neighbor_dispatch_applies_output_filter_fc_and_dscp_19309() {
    // End-to-end deferred neighbor delivery (`retry_pending_neigh`) of a parked
    // flowless IPv4 non-first fragment (`flow_key = None`) must carry the
    // egress output filter's `forwarding-class` queue and `dscp_rewrite` onto
    // the prepared TX request.
    let next_hop = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    let snapshot = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "reth0.0".into(),
            ifindex: 11,
            hardware_addr: "02:bf:72:00:80:08".into(),
            cos_shaping_rate_bytes_per_sec: 10_000_000,
            cos_shaping_burst_bytes: 256_000,
            cos_scheduler_map: "wan-map".into(),
            filter_output_v4: "out-neigh-l3".into(),
            ..Default::default()
        }],
        filters: vec![FirewallFilterSnapshot {
            name: "out-neigh-l3".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "mark-ef".into(),
                destination_addresses: vec!["172.16.80.200/32".into()],
                destination_constrained: true,
                protocols: vec!["tcp".into()],
                action: "accept".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(46),
                ..Default::default()
            }],
            ..Default::default()
        }],
        class_of_service: Some(three_class_cos_snapshot()),
        ..Default::default()
    };
    let mut forwarding = build_forwarding_state(&snapshot);
    forwarding.neighbors.insert(
        (11, next_hop),
        NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        },
    );

    let mut bindings = vec![BindingWorker::new_for_mirror_test(0, 0, 11, 0)];
    let wire_bytes = build_ipv4_non_first_frag_wire_bytes([10, 0, 61, 10], [172, 16, 80, 200], 0, 0);
    {
        let area_mut = bindings[0].umem.area() as *const MmapArea as *mut MmapArea;
        // SAFETY: single-threaded test; bytes written before read.
        unsafe {
            (*area_mut)
                .slice_mut(0, wire_bytes.len())
                .expect("umem slice")
                .copy_from_slice(&wire_bytes);
        }
    }

    let mut flow_src_addr = [0u8; 16];
    flow_src_addr[..4].copy_from_slice(&[10, 0, 61, 10]);
    let mut flow_dst_addr = [0u8; 16];
    flow_dst_addr[..4].copy_from_slice(&[172, 16, 80, 200]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 34,
        pkt_len: wire_bytes.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        flow_src_addr,
        flow_dst_addr,
        ..UserspaceDpMeta::default()
    };
    let pending = PendingNeighPacket {
        addr: 0,
        desc: XdpDesc {
            addr: 0,
            len: wire_bytes.len() as u32,
            options: 0,
        },
        meta,
        fabric_ingress_zone: None,
        decision: SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::MissingNeighbor,
                local_ifindex: 0,
                egress_ifindex: 11,
                tx_ifindex: 11,
                tunnel_endpoint_id: 0,
                next_hop: Some(next_hop),
                neighbor_mac: None,
                src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 1500,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        flow_key: None,
        queued_ns: 0,
        probe_attempts: 0,
    };
    bindings[0].pending_neigh.insert((11, next_hop), pending);

    let mut counters = BatchCounters::default();
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut shared_recycles = Vec::new();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().expect("binding");
    let recent_exceptions = Arc::new(std::sync::Mutex::new(
        crate::afxdp::ExceptionEventRing::new(),
    ));
    let mut retry_dbg = crate::afxdp::DebugPollCounters::default();

    retry_pending_neigh(
        binding,
        left,
        0,
        right,
        &lookup,
        &mirror_targets,
        &forwarding,
        &dynamic_neighbors,
        None,
        1_000_000_000,
        // SAFETY: `area` borrows `bindings[0].umem` for this single-threaded call.
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut counters,
        &recent_exceptions,
        &mut retry_dbg,
    );

    let prepared = binding
        .tx_pipeline
        .pending_tx_prepared
        .front()
        .expect("parked flowless fragment must be enqueued for TX");
    assert_eq!(
        prepared.cos_queue_id,
        Some(1),
        "#19309: neighbor_dispatch flowless retry must set output filter CoS queue"
    );
    assert_eq!(
        prepared.dscp_rewrite,
        Some(46),
        "#19309: neighbor_dispatch flowless retry must set output filter DSCP rewrite"
    );
}
