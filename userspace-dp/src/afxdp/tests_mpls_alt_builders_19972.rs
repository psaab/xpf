//! #19972: labelled routes must impose MPLS labels (EtherType 0x8847 + label stack)
//! across all alternate transmit builders:
//!   (a) deferred neighbor-retry (`retry_pending_neigh`)
//!   (b) over-MTU TCP segmentation (`segment_forwarded_tcp_frames_from_frame_with_dscp`
//!       and prepared-TX segmenter decline)
//!   (c) untunnelled NAT64 (`build_nat64_forwarded_frames_with_dscp`)

use super::*;
use crate::afxdp::neigh_schedule::next_due_for_pending;
use crate::afxdp::neighbor_dispatch::PROBE_SCHEDULE_NS;
use crate::mpls::{MplsImpositionEntry, MplsLabelWord, MplsLfibBuilder, MplsTtlMode};
use crate::test_zone_ids::*;

const EGRESS: i32 = 80;
const TX_IF: i32 = 22;
const NEXT_HOP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const SRC_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x16, 0x00, 0x01];
const DST_MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

fn forwarding_with_labelled_v4(mtu: usize, labels: &[u32]) -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        EGRESS,
        EgressInterface {
            bind_ifindex: TX_IF,
            vlan_id: 0,
            mtu,
            src_mac: SRC_MAC,
            zone_id: TEST_WAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(192, 0, 2, 10)),
            primary_v6: None,
        },
    );
    forwarding.routes_v4.insert(
        "inet.0".to_string(),
        vec![RouteEntryV4::single(
            PrefixV4::from_net("10.50.0.0/16".parse().unwrap()),
            EGRESS,
            0,
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            false,
            String::new(),
            0,
        )],
    );
    let mut builder = MplsLfibBuilder::new();
    builder.add_imposition_v4(
        0,
        Ipv4Addr::new(10, 50, 0, 0),
        16,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
        EGRESS,
        MplsImpositionEntry {
            out_labels: labels.iter().copied().collect(),
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
        },
    );
    forwarding.mpls = Arc::new(builder.build());
    forwarding.has_mpls = forwarding.mpls.has_mpls;
    forwarding
}

fn build_v4_tcp_frame(src: Ipv4Addr, dst: Ipv4Addr, payload_len: usize) -> Vec<u8> {
    let ip_len = 20 + 20 + payload_len;
    let mut frame = vec![0u8; 14 + ip_len];
    frame[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame[6..12].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[6] = 0x40; // DF
    ip[8] = 64; // TTL
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_sum = crate::afxdp::frame::checksum16(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    // TCP header at ip[20..40]
    ip[20..22].copy_from_slice(&40000u16.to_be_bytes());
    ip[22..24].copy_from_slice(&443u16.to_be_bytes());
    ip[24..28].copy_from_slice(&1000u32.to_be_bytes());
    ip[32] = 5 << 4;
    ip[33] = 0x18; // PSH|ACK
    ip[34..36].copy_from_slice(&65535u16.to_be_bytes());
    for (i, b) in ip[40..].iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }
    let _ = crate::afxdp::frame::recompute_l4_checksum_ipv4(ip, 20, PROTO_TCP, false);
    frame
}

fn meta_v4(src: Ipv4Addr, dst: Ipv4Addr, pkt_len: usize) -> UserspaceDpMeta {
    let mut src_addr = [0u8; 16];
    src_addr[..4].copy_from_slice(&src.octets());
    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(&dst.octets());
    UserspaceDpMeta {
        ingress_ifindex: 11,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: pkt_len as u16,
        flow_src_port: 40000,
        flow_dst_port: 443,
        flow_src_addr: src_addr,
        flow_dst_addr: dst_addr,
        ..UserspaceDpMeta::default()
    }
}

fn assert_mpls_stack(frame: &[u8], expected_labels: &[u32]) {
    assert_eq!(
        u16::from_be_bytes([frame[12], frame[13]]),
        0x8847,
        "emitted frame must carry MPLS unicast EtherType 0x8847"
    );
    for (i, &want) in expected_labels.iter().enumerate() {
        let off = 14 + i * 4;
        let word = MplsLabelWord::decode([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
        assert_eq!(word.label, want, "label stack slot {i} mismatch");
        assert_eq!(
            word.bos,
            i + 1 == expected_labels.len(),
            "BoS bit mismatch at slot {i}"
        );
    }
}

#[test]
fn retry_pending_neigh_imposes_mpls_on_labelled_route_19972() {
    let labels = [700u32, 701u32];
    let forwarding = forwarding_with_labelled_v4(1500, &labels);
    let src = Ipv4Addr::new(10, 1, 1, 10);
    let dst = Ipv4Addr::new(10, 50, 1, 5);
    let frame = build_v4_tcp_frame(src, dst, 64);
    let meta = meta_v4(src, dst, frame.len());

    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, TX_IF, 0),
    ];
    unsafe {
        bindings[0]
            .umem
            .area()
            .slice_mut_unchecked(0, frame.len())
            .expect("ingress frame")
            .copy_from_slice(&frame);
    }
    let queued_ns = 1_000_000_000u64;
    let key = (EGRESS, NEXT_HOP);
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::MissingNeighbor,
            local_ifindex: 0,
            egress_ifindex: EGRESS,
            tx_ifindex: TX_IF,
            tunnel_endpoint_id: 0,
            next_hop: Some(NEXT_HOP),
            neighbor_mac: None,
            src_mac: Some(SRC_MAC),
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
    bindings[0].pending_neigh.insert(
        key,
        PendingNeighPacket {
            addr: 0,
            desc: XdpDesc {
                addr: 0,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
            fabric_ingress_zone: None,
            decision,
            flow_key: None,
            queued_ns,
            probe_attempts: 0,
            dpi_app_id: 0,
        },
    );
    bindings[0].pending_neigh_schedule.arm(
        key,
        next_due_for_pending(
            queued_ns,
            queued_ns,
            0,
            PENDING_NEIGH_TIMEOUT_NS,
            PROBE_SCHEDULE_NS,
        ),
    );
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    dynamic_neighbors.insert(key, NeighborEntry { mac: DST_MAC });

    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut shared_recycles = Vec::new();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().expect("ingress binding");
    let mut counters = BatchCounters::default();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut dbg = DebugPollCounters::default();

    retry_pending_neigh(
        binding,
        left,
        0,
        right,
        &binding_lookup,
        &mirror_targets,
        &forwarding,
        &dynamic_neighbors,
        None,
        queued_ns + 100,
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut counters,
        &recent_exceptions,
        &mut dbg,
    );

    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len(),
        1,
        "labelled retry must emit through copy path with MPLS stack"
    );
    assert!(
        bindings[1].tx_pipeline.pending_tx_prepared.is_empty(),
        "labelled retry must not rewrite in place without MPLS imposition"
    );
    let emitted = &bindings[1].tx_pipeline.pending_tx_local[0].bytes;
    assert_mpls_stack(emitted, &labels);
    assert_eq!(emitted.len(), frame.len() + labels.len() * 4);
}

#[test]
fn tcp_segmentation_imposes_mpls_and_accounts_for_label_overhead_19972() {
    let labels = [810u32, 811u32];
    let mtu = 1200usize;
    let forwarding = forwarding_with_labelled_v4(mtu, &labels);
    let src = Ipv4Addr::new(10, 1, 1, 10);
    let dst = Ipv4Addr::new(10, 50, 2, 20);
    // 2400B payload > 1200B MTU: requires multi-segment TCP split.
    let frame = build_v4_tcp_frame(src, dst, 2400);
    let meta = meta_v4(src, dst, frame.len());
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: EGRESS,
            tx_ifindex: TX_IF,
            tunnel_endpoint_id: 0,
            next_hop: Some(NEXT_HOP),
            neighbor_mac: Some(DST_MAC),
            src_mac: Some(SRC_MAC),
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

    let segments = crate::afxdp::frame::segment_forwarded_tcp_frames_from_frame_with_dscp(
        &frame,
        meta,
        &decision,
        &forwarding,
        false,
        None,
        None,
        Some(46), // EF DSCP remark must land on inner IP header before imposition
    )
    .expect("over-MTU labelled TCP must segment");
    assert!(segments.len() >= 3, "expected >=3 segments, got {}", segments.len());
    for (seg, commit) in segments {
        assert!(commit.is_none());
        assert_mpls_stack(&seg, &labels);
        assert!(
            seg.len() <= 14 + mtu,
            "labelled segment {} exceeds L2+MTU {}",
            seg.len(),
            14 + mtu
        );
        // Inner IPv4 starts at 14 + 8 = 22; DSCP byte is ip[1] >> 2.
        assert_eq!(seg[22 + 1] >> 2, 46, "DSCP rewrite must survive MPLS imposition");
        crate::afxdp::cos::redirect_pool::recycle(seg);
    }
}

#[test]
fn nat64_untunnelled_imposes_mpls_on_labelled_v4_route_19972() {
    let labels = [900u32];
    let forwarding = forwarding_with_labelled_v4(1500, &labels);
    // Minimal Ethernet + IPv6 + UDP frame destined for NAT64 translation to 10.50.3.30.
    let mut frame = vec![0u8; 14 + 40 + 8 + 16];
    frame[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame[6..12].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let ip6 = &mut frame[14..];
    ip6[0] = 0x60;
    ip6[4..6].copy_from_slice(&24u16.to_be_bytes()); // 8B UDP + 16B payload
    ip6[6] = PROTO_UDP;
    ip6[7] = 64;
    let src_v6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10);
    let dst_v6 = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0x0a32, 0x031e);
    ip6[8..24].copy_from_slice(&src_v6.octets());
    ip6[24..40].copy_from_slice(&dst_v6.octets());
    ip6[40..42].copy_from_slice(&12345u16.to_be_bytes());
    ip6[42..44].copy_from_slice(&53u16.to_be_bytes());
    ip6[44..46].copy_from_slice(&24u16.to_be_bytes());

    let meta = UserspaceDpMeta {
        ingress_ifindex: 11,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 54,
        pkt_len: frame.len() as u16,
        flow_src_port: 12345,
        flow_dst_port: 53,
        flow_src_addr: src_v6.octets(),
        flow_dst_addr: dst_v6.octets(),
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: EGRESS,
            tx_ifindex: TX_IF,
            tunnel_endpoint_id: 0,
            next_hop: Some(NEXT_HOP),
            neighbor_mac: Some(DST_MAC),
            src_mac: Some(SRC_MAC),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 50, 3, 30))),
            rewrite_src_port: Some(41000),
            rewrite_dst_port: None,
            nat64: true,
            nptv6: false,
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };

    let built = crate::afxdp::frame::build_nat64_forwarded_frames_with_dscp(
        &frame,
        meta,
        &decision,
        None,
        false,
        &forwarding,
        1500,
        0,
        None,
        Some(34),
    )
    .expect("NAT64 onto labelled v4 route must build");
    assert_eq!(built.len(), 1);
    let (out, commit) = built.into_iter().next().unwrap();
    assert!(commit.is_none());
    assert_mpls_stack(&out, &labels);
    // Inner translated IPv4 starts at 14 + 4 = 18; version 4 and DSCP 34.
    assert_eq!(out[18] >> 4, 4);
    assert_eq!(out[18 + 1] >> 2, 34);
    crate::afxdp::cos::redirect_pool::recycle(out);
}

#[test]
fn dscp_rewrite_ignores_mpls_ethertype_labels_19972() {
    // Label 0x40001 starts with high nibble 4 (looks like IPv4 version nibble),
    // and 0x60001 starts with high nibble 6 (looks like IPv6 version nibble).
    // apply_dscp_rewrite_to_frame must check EtherType 0x0800/0x86dd and leave
    // EtherType 0x8847 MPLS frames byte-identical.
    for label in [0x40001u32, 0x60001u32] {
        let mut frame = vec![0u8; 14 + 4 + 40];
        frame[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
        let word = MplsLabelWord {
            label,
            tc: 0,
            bos: true,
            ttl: 64,
        }
        .encode();
        frame[14..18].copy_from_slice(&word);
        let original = frame.clone();
        assert_eq!(
            crate::afxdp::frame::apply_dscp_rewrite_to_frame(&mut frame, 46),
            None,
            "EtherType 0x8847 (label {label:#x}) must be skipped by DSCP rewrite"
        );
        assert_eq!(
            frame, original,
            "MPLS label stack (label {label:#x}) must remain byte-identical"
        );
    }
}

#[test]
fn deferred_retry_applies_dscp_before_mpls_imposition_19972() {
    // Use top label 0x40001 (nibble 4) to verify DSCP lands on inner IPv4,
    // not on the MPLS label word.
    let labels = [0x40001u32, 701u32];
    let forwarding = forwarding_with_labelled_v4(1500, &labels);
    let src = Ipv4Addr::new(10, 1, 1, 10);
    let dst = Ipv4Addr::new(10, 50, 1, 5);
    let frame = build_v4_tcp_frame(src, dst, 64);
    let meta = meta_v4(src, dst, frame.len());
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: EGRESS,
            tx_ifindex: TX_IF,
            tunnel_endpoint_id: 0,
            next_hop: Some(NEXT_HOP),
            neighbor_mac: Some(DST_MAC),
            src_mac: Some(SRC_MAC),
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

    let (emitted, commit) = crate::afxdp::frame::build_forwarded_frame_from_frame_with_options(
        &frame,
        meta,
        &decision,
        &forwarding,
        ForwardFrameBuildOptions {
            apply_nat_on_fabric: false,
            expected_ports: None,
            dscp_rewrite: Some(46),
            allow_sub1280_outer_frag: false,
        },
        None,
    )
    .expect("labelled deferred-retry builder must succeed with DSCP rewrite");
    assert!(commit.is_none());
    assert_mpls_stack(&emitted, &labels);
    let inner_ip = &emitted[14 + labels.len() * 4..];
    assert_eq!(inner_ip[0] >> 4, 4);
    assert_eq!(
        inner_ip[1] >> 2,
        46,
        "deferred-retry/copy-fallback DSCP rewrite must land on inner IPv4 header"
    );
    assert_eq!(
        crate::afxdp::frame::checksum16(&inner_ip[..20]),
        0,
        "inner IPv4 header checksum must remain valid after pre-imposition DSCP rewrite"
    );
    crate::afxdp::cos::redirect_pool::recycle(emitted);
}

#[test]
fn nat64_mpls_ptb_accounts_for_label_overhead_19972() {
    // 2 MPLS labels = 8 bytes overhead on a 1500B egress -> effective v4 MTU = 1492,
    // effective IPv6 inner MTU = 1512. An IPv6 UDP datagram translating to 1496B v4
    // (1516B IPv6) fits 1500B unlabelled but exceeds 1492B labelled, so PTB(1512)
    // must be emitted.
    let labels = [900u32, 901u32];
    let mut forwarding = forwarding_with_labelled_v4(1500, &labels);
    forwarding.egress.insert(
        11,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 0,
            mtu: 1500,
            src_mac: SRC_MAC,
            zone_id: TEST_LAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 1, 1, 1)),
            primary_v6: Some(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1)),
        },
    );
    let udp_payload_len = 1496 - 20 - 8; // translates to 1496B IPv4 (> 1492, <= 1500)
    let mut frame = vec![0u8; 14 + 40 + 8 + udp_payload_len];
    frame[0..6].copy_from_slice(&SRC_MAC);
    frame[6..12].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let ip6 = &mut frame[14..];
    ip6[0] = 0x60;
    ip6[4..6].copy_from_slice(&((8 + udp_payload_len) as u16).to_be_bytes());
    ip6[6] = PROTO_UDP;
    ip6[7] = 64;
    let src_v6 = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10);
    let dst_v6 = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0x0a32, 0x031e);
    ip6[8..24].copy_from_slice(&src_v6.octets());
    ip6[24..40].copy_from_slice(&dst_v6.octets());
    ip6[40..42].copy_from_slice(&12345u16.to_be_bytes());
    ip6[42..44].copy_from_slice(&53u16.to_be_bytes());
    ip6[44..46].copy_from_slice(&((8 + udp_payload_len) as u16).to_be_bytes());

    let meta: ForwardPacketMeta = UserspaceDpMeta {
        ingress_ifindex: 11,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 54,
        pkt_len: frame.len() as u16,
        flow_src_port: 12345,
        flow_dst_port: 53,
        flow_src_addr: src_v6.octets(),
        flow_dst_addr: dst_v6.octets(),
        ..UserspaceDpMeta::default()
    }
    .into();
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: EGRESS,
            tx_ifindex: TX_IF,
            tunnel_endpoint_id: 0,
            next_hop: Some(NEXT_HOP),
            neighbor_mac: Some(DST_MAC),
            src_mac: Some(SRC_MAC),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 50, 3, 30))),
            rewrite_src_port: Some(41000),
            rewrite_dst_port: None,
            nat64: true,
            nptv6: false,
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let ingress = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let outcome = crate::afxdp::tx::dispatch::compute_forwarded_egress_ptb_with_dynamic(
        &frame,
        meta,
        &decision,
        &forwarding,
        true,
        false,
        &ingress.identity(),
        &recent_exceptions,
        None,
    );
    assert!(
        outcome.mtu_signalled,
        "untunnelled NAT64 over labelled MPLS egress must signal PTB when post-imposition frame exceeds egress MTU"
    );
    let ptb = outcome
        .ptb_reply
        .expect("ICMPv6 Packet Too Big reply must be generated");
    // ICMPv6 PTB MTU field is at Ethernet(14) + IPv6(40) + ICMPv6 hdr(4) = offset 58..62.
    let advertised_mtu = u32::from_be_bytes([ptb[58], ptb[59], ptb[60], ptb[61]]);
    assert_eq!(
        advertised_mtu, 1512,
        "PTB MTU must reflect 1500 - 8B MPLS + 20B IPv6/IPv4 delta = 1512"
    );
}
