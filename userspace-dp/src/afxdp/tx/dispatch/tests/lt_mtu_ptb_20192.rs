use super::*;
use crate::afxdp::LoopbackPeerEndpoint;
use crate::afxdp::cos::redirect_pool;
use crate::afxdp::loopback_pair::{
    clear_worker_loopback_reinject_for_test, loopback_drop_counters, pop_worker_loopback_reinject,
    try_intercept_pending_loopback_forward,
};
use std::net::{Ipv4Addr, Ipv6Addr};

fn lt_mtu_forwarding(lt_mtu: usize) -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    // Ingress interface (ifindex 11) with primary v4 + v6 addresses so
    // build_frag_needed_v4 / build_packet_too_big_v6 can source ICMP replies.
    forwarding.egress.insert(
        11,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 0,
            mtu: 9000,
            src_mac: [0x02, 0xaa, 0x00, 0x00, 0x00, 0x11],
            zone_id: TEST_LAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 11, 1)),
            primary_v6: Some(Ipv6Addr::new(0x2001, 0xdb8, 0x11, 0, 0, 0, 0, 1)),
        },
    );
    forwarding.ifindex_to_zone_id.insert(11, TEST_LAN_ZONE_ID);
    forwarding.parity.loopback_peers.insert(
        80,
        LoopbackPeerEndpoint {
            peer_ifindex: 81,
            local_mac: [0x02, 0x4c, 0x54, 0, 0, 1],
            peer_mac: [0x02, 0x4c, 0x54, 0, 0, 2],
            admin_disabled: false,
            peer_admin_disabled: false,
            mtu: lt_mtu,
            redundancy_group: 0,
            peer_redundancy_group: 0,
        },
    );
    forwarding
}

fn build_udp_v4_pkt(payload_len: usize, df: bool) -> Vec<u8> {
    let ip_len = 20 + 8 + payload_len;
    let mut pkt = vec![0u8; 14 + ip_len];
    pkt[0..6].copy_from_slice(&[0x02, 0xaa, 0x00, 0x00, 0x00, 0x11]);
    pkt[6..12].copy_from_slice(&[0x02, 0xbb, 0x00, 0x00, 0x00, 0x01]);
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut pkt[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    ip[6] = if df { 0x40 } else { 0x00 };
    ip[8] = 64;
    ip[9] = PROTO_UDP;
    ip[12..16].copy_from_slice(&[10, 0, 11, 10]);
    ip[16..20].copy_from_slice(&[198, 51, 100, 50]);
    let csum = crate::lb::packet::ipv4_header_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    let udp = &mut ip[20..];
    udp[0..2].copy_from_slice(&40000u16.to_be_bytes());
    udp[2..4].copy_from_slice(&5353u16.to_be_bytes());
    udp[4..6].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    udp[8..].fill(0xAB);
    pkt
}

fn build_udp_v6_pkt(payload_len: usize) -> Vec<u8> {
    let udp_len = 8 + payload_len;
    let mut pkt = vec![0u8; 14 + 40 + udp_len];
    pkt[0..6].copy_from_slice(&[0x02, 0xaa, 0x00, 0x00, 0x00, 0x11]);
    pkt[6..12].copy_from_slice(&[0x02, 0xbb, 0x00, 0x00, 0x00, 0x01]);
    pkt[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let ip = &mut pkt[14..];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    ip[6] = PROTO_UDP;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0x11, 0, 0, 0, 0, 10).octets());
    ip[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0x22, 0, 0, 0, 0, 50).octets());
    let udp = &mut ip[40..];
    udp[0..2].copy_from_slice(&40000u16.to_be_bytes());
    udp[2..4].copy_from_slice(&5353u16.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt
}

fn build_tcp_v4_pkt(payload_len: usize) -> Vec<u8> {
    let ip_len = 20 + 20 + payload_len;
    let mut pkt = vec![0u8; 14 + ip_len];
    pkt[0..6].copy_from_slice(&[0x02, 0xaa, 0x00, 0x00, 0x00, 0x11]);
    pkt[6..12].copy_from_slice(&[0x02, 0xbb, 0x00, 0x00, 0x00, 0x01]);
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut pkt[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0x2222u16.to_be_bytes());
    ip[6] = 0x40; // DF=1
    ip[8] = 64;
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&[10, 0, 11, 10]);
    ip[16..20].copy_from_slice(&[198, 51, 100, 50]);
    let csum = crate::lb::packet::ipv4_header_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    let tcp = &mut ip[20..];
    tcp[0..2].copy_from_slice(&45000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&2000u32.to_be_bytes());
    tcp[12] = 0x50; // data offset = 20 bytes
    tcp[13] = 0x18; // PSH | ACK
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    pkt
}

#[test]
fn lt_mtu_exceeded_segments_tcp_fragments_nodf_emits_ptb_and_exposes_counter_20192() {
    let _g = crate::afxdp::icmp_ratelimit::global_bucket_test_lock();
    let forwarding = lt_mtu_forwarding(1500);
    let mut ingress = BindingWorker::new_for_mirror_test(0, 0, 11, 0);

    // 1. IPv4 DF=1 UDP (1600B L3 > 1500B lt-* MTU) -> ICMPv4 Type 3 Code 4
    //    (Frag Needed, next-hop MTU = 1500) + mtu_exceeded counter incremented.
    clear_worker_loopback_reinject_for_test();
    let drop_before = loopback_drop_counters().mtu_exceeded.load(Ordering::Relaxed);
    let v4_df = build_udp_v4_pkt(1600 - 28, true);
    let mut req_v4_df = test_live_forward_request_for_frame(
        v4_df.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    req_v4_df.meta.protocol = PROTO_UDP;
    req_v4_df.frame = PendingForwardFrame::Owned(v4_df);
    assert!(try_intercept_pending_loopback_forward(
        &forwarding,
        &mut ingress,
        &req_v4_df,
        None,
    ));
    assert!(pop_worker_loopback_reinject().is_none());
    assert_eq!(
        loopback_drop_counters().mtu_exceeded.load(Ordering::Relaxed),
        drop_before + 1
    );
    let icmp_v4 = ingress
        .tx_pipeline
        .pending_tx_local
        .pop_front()
        .expect("IPv4 DF oversize must enqueue ICMPv4 Frag Needed");
    assert_eq!(icmp_v4.bytes[14 + 9], PROTO_ICMP);
    assert_eq!(icmp_v4.bytes[14 + 20], 3, "ICMPv4 type must be 3 (Dest Unreachable)");
    assert_eq!(icmp_v4.bytes[14 + 21], 4, "ICMPv4 code must be 4 (Frag Needed)");
    assert_eq!(
        u16::from_be_bytes([icmp_v4.bytes[14 + 26], icmp_v4.bytes[14 + 27]]),
        1500,
        "ICMPv4 Frag Needed must advertise lt-* peer MTU 1500"
    );

    // 2. IPv6 UDP (1600B L3 > 1500B lt-* MTU) -> ICMPv6 Type 2 Code 0 (PTB,
    //    MTU = 1500) + mtu_exceeded counter incremented.
    let v6_big = build_udp_v6_pkt(1600 - 48);
    let mut req_v6 = test_live_forward_request_for_frame(
        v6_big.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    req_v6.meta.addr_family = libc::AF_INET6 as u8;
    req_v6.meta.protocol = PROTO_UDP;
    req_v6.meta.l4_offset = 54;
    req_v6.frame = PendingForwardFrame::Owned(v6_big);
    assert!(try_intercept_pending_loopback_forward(
        &forwarding,
        &mut ingress,
        &req_v6,
        None,
    ));
    assert!(pop_worker_loopback_reinject().is_none());
    assert_eq!(
        loopback_drop_counters().mtu_exceeded.load(Ordering::Relaxed),
        drop_before + 2
    );
    let icmp_v6 = ingress
        .tx_pipeline
        .pending_tx_local
        .pop_front()
        .expect("IPv6 oversize must enqueue ICMPv6 PTB");
    assert_eq!(icmp_v6.bytes[14 + 6], PROTO_ICMPV6);
    assert_eq!(icmp_v6.bytes[14 + 40], 2, "ICMPv6 type must be 2 (Packet Too Big)");
    assert_eq!(icmp_v6.bytes[14 + 41], 0, "ICMPv6 code must be 0");
    assert_eq!(
        u32::from_be_bytes([
            icmp_v6.bytes[14 + 44],
            icmp_v6.bytes[14 + 45],
            icmp_v6.bytes[14 + 46],
            icmp_v6.bytes[14 + 47],
        ]),
        1500,
        "ICMPv6 PTB must advertise lt-* peer MTU 1500"
    );

    // 3. Eligible TCP (2400B payload > 1500B lt-* MTU) -> segmented into
    //    peer-MTU-sized segments re-injected onto lt-* peer (NO drop, NO PTB).
    let tcp_big = build_tcp_v4_pkt(2400);
    let mut req_tcp = test_live_forward_request_for_frame(
        tcp_big.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    req_tcp.meta.protocol = PROTO_TCP;
    req_tcp.frame = PendingForwardFrame::Owned(tcp_big);
    assert!(try_intercept_pending_loopback_forward(
        &forwarding,
        &mut ingress,
        &req_tcp,
        None,
    ));
    assert!(
        ingress.tx_pipeline.pending_tx_local.is_empty(),
        "segmented TCP must not emit PTB"
    );
    let mut seg_count = 0usize;
    let mut total_tcp_payload = 0usize;
    while let Some((seg, _meta)) = pop_worker_loopback_reinject() {
        let l3_len = seg.len() - 14;
        assert!(l3_len <= 1500, "segment L3 len {l3_len} must fit lt-* MTU 1500");
        total_tcp_payload += l3_len - 40;
        seg_count += 1;
        redirect_pool::recycle(seg);
    }
    assert!(seg_count >= 2, "oversized TCP must split into >=2 segments");
    assert_eq!(total_tcp_payload, 2400, "segmented TCP must preserve exact payload length");

    // 4. IPv4 DF=0 UDP (1600B L3 > 1500B lt-* MTU) -> RFC 791 fragmented into
    //    >=2 fragments fitting 1500B MTU and re-injected onto peer (NO drop).
    let v4_nodf = build_udp_v4_pkt(1600 - 28, false);
    let mut req_nodf = test_live_forward_request_for_frame(
        v4_nodf.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    req_nodf.meta.protocol = PROTO_UDP;
    req_nodf.frame = PendingForwardFrame::Owned(v4_nodf);
    assert!(try_intercept_pending_loopback_forward(
        &forwarding,
        &mut ingress,
        &req_nodf,
        None,
    ));
    assert!(
        ingress.tx_pipeline.pending_tx_local.is_empty(),
        "fragmented DF=0 IPv4 must not emit Frag Needed"
    );
    let mut frag_count = 0usize;
    while let Some((frag, meta)) = pop_worker_loopback_reinject() {
        let l3_len = frag.len() - 14;
        assert!(l3_len <= 1500, "IPv4 fragment L3 len {l3_len} must fit lt-* MTU 1500");
        if frag_count == 0 {
            assert_eq!(meta.protocol, PROTO_UDP);
            assert_eq!(meta.flow_src_port, 40000);
            assert_eq!(meta.flow_dst_port, 5353);
        } else {
            // #20192: non-first IPv4 fragment carries non-zero 0xAB payload bytes;
            // metadata MUST carry SHIM_PROTO_FRAGMENT_NO_L4 with zeroed L4 fields.
            assert_eq!(meta.protocol, crate::session::SHIM_PROTO_FRAGMENT_NO_L4);
            assert_eq!(meta.flow_src_port, 0);
            assert_eq!(meta.flow_dst_port, 0);
            assert_eq!(meta.tcp_flags, 0);
            assert_eq!(meta.payload_offset, meta.l4_offset);
        }
        frag_count += 1;
        redirect_pool::recycle(frag);
    }
    assert_eq!(frag_count, 2, "1600B DF=0 UDP must fragment into 2 IPv4 fragments at MTU 1500");

    // 4b. Non-fragmentable DF=0 IPv4 (already a non-first fragment > MTU): drops
    //     with mtu_exceeded incremented and MUST NOT emit a false ICMPv4 Frag Needed.
    let mut v4_nodf_nonfirst = build_udp_v4_pkt(1600 - 28, false);
    v4_nodf_nonfirst[14 + 6] = 0x00;
    v4_nodf_nonfirst[14 + 7] = 0x10; // non-zero fragment offset (128B), DF=0
    let csum = crate::lb::packet::ipv4_header_checksum(&v4_nodf_nonfirst[14..34]);
    v4_nodf_nonfirst[14 + 10..14 + 12].copy_from_slice(&csum.to_be_bytes());
    let mut req_nodf_drop = test_live_forward_request_for_frame(
        v4_nodf_nonfirst.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    req_nodf_drop.meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
    req_nodf_drop.frame = PendingForwardFrame::Owned(v4_nodf_nonfirst);
    let drop_before_nodf = loopback_drop_counters().mtu_exceeded.load(Ordering::Relaxed);
    assert!(try_intercept_pending_loopback_forward(
        &forwarding,
        &mut ingress,
        &req_nodf_drop,
        None,
    ));
    assert!(pop_worker_loopback_reinject().is_none());
    assert_eq!(
        loopback_drop_counters().mtu_exceeded.load(Ordering::Relaxed),
        drop_before_nodf + 1
    );
    assert!(
        ingress.tx_pipeline.pending_tx_local.is_empty(),
        "non-fragmentable DF=0 IPv4 drop must NOT emit false ICMPv4 Frag Needed"
    );

    // 4c. Multi-hop lt-* ingress (ingress_ifindex is itself an lt-* peer):
    //     oversized DF=1 packet drops with mtu_exceeded and MUST NOT enqueue raw
    //     virtual lt-* MACs onto the physical ingress binding's pending_tx_local.
    let mut multihop_fwd = forwarding.clone();
    multihop_fwd.parity.loopback_peers.insert(
        81,
        LoopbackPeerEndpoint {
            peer_ifindex: 80,
            local_mac: [0x02, 0x4c, 0x54, 0, 0, 2],
            peer_mac: [0x02, 0x4c, 0x54, 0, 0, 1],
            admin_disabled: false,
            peer_admin_disabled: false,
            mtu: 1500,
            redundancy_group: 0,
            peer_redundancy_group: 0,
        },
    );
    multihop_fwd.egress.insert(
        81,
        EgressInterface {
            bind_ifindex: 81,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0x4c, 0x54, 0, 0, 2],
            zone_id: TEST_LAN_ZONE_ID,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 81, 1)),
            primary_v6: None,
        },
    );
    let v4_df_mh = build_udp_v4_pkt(1600 - 28, true);
    let mut req_mh = test_live_forward_request_for_frame(
        v4_df_mh.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    req_mh.meta.ingress_ifindex = 81;
    req_mh.meta.protocol = PROTO_UDP;
    req_mh.frame = PendingForwardFrame::Owned(v4_df_mh);
    assert!(try_intercept_pending_loopback_forward(
        &multihop_fwd,
        &mut ingress,
        &req_mh,
        None,
    ));
    assert!(
        ingress.tx_pipeline.pending_tx_local.is_empty(),
        "lt-* ingress must suppress raw physical-binding PTB TX"
    );

    // 5. Operator-visible wire roundtrip of ProcessStatus.loopback_mtu_exceeded_drops_total.
    let status = crate::protocol::ProcessStatus {
        loopback_mtu_exceeded_drops_total: loopback_drop_counters()
            .mtu_exceeded
            .load(Ordering::Relaxed),
        ..Default::default()
    };
    let val = serde_json::to_value(&status).expect("serialize ProcessStatus");
    assert!(
        val["loopback_mtu_exceeded_drops_total"].as_u64().unwrap_or(0) >= 2,
        "ProcessStatus must expose loopback_mtu_exceeded_drops_total"
    );
}
