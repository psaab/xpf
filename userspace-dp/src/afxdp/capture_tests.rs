use super::*;
use std::net::Ipv6Addr;

fn build_eth_ipv4_udp(
    vlan_id: Option<u16>,
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    if let Some(vid) = vlan_id {
        pkt.extend_from_slice(&0x8100u16.to_be_bytes());
        pkt.extend_from_slice(&vid.to_be_bytes());
    }
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    let ip_len = (20 + 8 + payload.len()) as u16;
    pkt.push(0x45);
    pkt.push(0);
    pkt.extend_from_slice(&ip_len.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 0]);
    pkt.push(64);
    pkt.push(17); // UDP
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(payload);
    pkt
}

fn build_raw_ipv6_tcp(src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(60);
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&20u16.to_be_bytes());
    pkt.push(6); // TCP
    pkt.push(64);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&[0u8; 16]);
    pkt
}

#[test]
fn spsc_ring_preserves_order_bounds_and_drop_accounting() {
    let ring = CaptureWorkerRing::new(8);
    assert_eq!(ring.capacity(), 8);

    for i in 0..10u32 {
        let payload = vec![i as u8; 64];
        let pushed = ring.push(
            1_700_000_000,
            i * 1000,
            12,
            1,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            64,
            &payload,
        );
        if i < 8 {
            assert!(pushed, "slot {i} should fit");
        } else {
            assert!(!pushed, "slot {i} should drop on full ring");
        }
    }
    assert_eq!(ring.dropped(), 2);
    assert_eq!(ring.pending(), 8);

    let mut drained = Vec::new();
    let got = ring.drain_into(&mut drained, 5);
    assert_eq!(got, 5);
    assert_eq!(drained.len(), 5);
    for (idx, pkt) in drained.iter().enumerate() {
        assert_eq!(pkt.ts_nsec, (idx as u32) * 1000);
        assert_eq!(pkt.data, vec![idx as u8; 64]);
        assert_eq!(pkt.ifindex, 12);
        assert_eq!(pkt.direction, CAP_DIR_RX);
    }

    // Wrap-around push after partial drain.
    assert!(ring.push(
        1_700_000_001,
        99,
        12,
        1,
        CAP_DIR_TX,
        LINKTYPE_ETHERNET,
        13,
        &[0xab; 13]
    ));
    drained.clear();
    let got2 = ring.drain_into(&mut drained, 16);
    assert_eq!(got2, 4);
    assert_eq!(drained[3].data, vec![0xab; 13]);
    assert_eq!(drained[3].direction, CAP_DIR_TX);
}

#[test]
fn capture_filter_matches_vlan_ipv4_ipv6_and_tunnel_inner() {
    let vlan_pkt = build_eth_ipv4_udp(
        Some(100),
        [10, 0, 1, 10],
        [198, 51, 100, 20],
        40000,
        443,
        b"hello",
    );

    let mut f = CaptureFilter::default();
    f.proto = 17;
    f.src = CapturePrefixFilter::parse("10.0.1.0/24").unwrap();
    f.dst_port = 443;
    assert!(f.matches_l2(&vlan_pkt));

    f.dst_port = 80;
    assert!(!f.matches_l2(&vlan_pkt));

    let v6_src = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).octets();
    let v6_dst = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2).octets();
    let inner_v6 = build_raw_ipv6_tcp(v6_src, v6_dst, 51234, 8443);

    let mut f6 = CaptureFilter::default();
    f6.proto = 6;
    f6.host = CapturePrefixFilter::parse("2001:db8:2::/48").unwrap();
    f6.port = 8443;
    assert!(f6.matches_inner_ip(&inner_v6));
    assert!(!f6.matches_l2(&inner_v6));
}

#[test]
fn capture_hub_auto_disarms_on_budget_timeout_and_lease_expiry() {
    let hub = CaptureHub::new();
    assert!(!hub.is_armed());

    let pkt = build_eth_ipv4_udp(None, [10, 1, 1, 1], [10, 2, 2, 2], 1234, 5678, b"abcd");
    let mut cfg = CaptureSessionConfig::default();
    cfg.max_packets = 2;
    cfg.timeout_secs = 10;
    cfg.snaplen = 64;
    let id = hub
        .arm(cfg, 2, 1_000_000_000)
        .expect("initial arm succeeds");
    assert!(id > 0);
    assert!(hub.is_armed());
    // Concurrent arm while active and unexpired must fail closed.
    assert!(
        hub.arm(CaptureSessionConfig::default(), 2, 1_050_000_000)
            .is_err()
    );

    // Out-of-range worker_id must drop fail-closed instead of aliasing worker 0.
    assert!(!hub.capture_packet(5, 7, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, 1_060_000_000));

    assert!(hub.capture_packet(0, 7, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, 1_100_000_000));
    assert!(hub.is_armed());
    assert!(hub.capture_packet(1, 7, 1, CAP_DIR_TX, LINKTYPE_ETHERNET, &pkt, 1_200_000_000));
    // Budget exhausted -> auto-disarmed AFTER final packet was pushed into the ring.
    assert!(!hub.is_armed());
    assert!(!hub.capture_packet(0, 7, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, 1_300_000_000));

    // Wrong session_id must fail closed on drain.
    assert!(
        hub.drain_with_mask(Some(id + 99), 16, 1_400_000_000, None)
            .is_err()
    );

    let drained = hub
        .drain_with_mask(Some(id), 16, 1_400_000_000, None)
        .expect("drain with matching session_id");
    assert_eq!(drained.packets.len(), 2);
    assert!(!drained.armed);
    assert_eq!(drained.dropped_total, 1); // unmapped worker_id=5 drop accounted

    // Lease expiry auto-disarm (simulating client disconnect).
    let mut cfg2 = CaptureSessionConfig::default();
    cfg2.max_packets = 100;
    cfg2.timeout_secs = 60;
    cfg2.lease_timeout_ns = 2_000_000_000;
    hub.arm(cfg2, 1, 10_000_000_000)
        .expect("second arm after disarm");
    assert!(hub.is_armed());
    assert!(!hub.capture_packet(0, 7, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, 12_500_000_000));
    assert!(!hub.is_armed());
}

#[test]
fn capture_drain_is_fair_round_robin_across_workers() {
    let hub = CaptureHub::new();
    let mut cfg = CaptureSessionConfig::default();
    cfg.max_packets = 100;
    cfg.timeout_secs = 30;
    let sid = hub.arm(cfg, 2, 1_000_000_000).expect("arm");
    let pkt = build_eth_ipv4_udp(None, [10, 1, 1, 1], [10, 2, 2, 2], 1234, 5678, b"fair");
    // Flood worker 0 with 20 packets and worker 1 with 4 packets.
    for i in 0..20u64 {
        assert!(hub.capture_packet(
            0,
            7,
            0,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &pkt,
            1_000_000_000 + i
        ));
    }
    for i in 0..4u64 {
        assert!(hub.capture_packet(
            1,
            8,
            1,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &pkt,
            1_000_000_100 + i
        ));
    }
    // Drain only 4 packets: fair quota must include packets from BOTH worker 0 (ifindex 7) and worker 1 (ifindex 8).
    let drained = hub
        .drain_with_mask(Some(sid), 4, 1_000_001_000, None)
        .expect("drain");
    assert_eq!(drained.packets.len(), 4);
    assert!(drained.packets.iter().any(|p| p.ifindex == 7));
    assert!(drained.packets.iter().any(|p| p.ifindex == 8));
}

#[test]
fn pcapng_and_pcap_encoders_emit_valid_blocks() {
    let pkt1 = CapturedPacket {
        ts_sec: 1_700_000_000,
        ts_nsec: 123_456_789,
        ifindex: 5,
        queue_id: 2,
        direction: CAP_DIR_RX,
        link_type: LINKTYPE_ETHERNET,
        orig_len: 128,
        data: vec![0x11; 64],
    };
    let pkt2 = CapturedPacket {
        ts_sec: 1_700_000_001,
        ts_nsec: 987_654_321,
        ifindex: 9,
        queue_id: 0,
        direction: CAP_DIR_TUNNEL_IN,
        link_type: LINKTYPE_RAW,
        orig_len: 80,
        data: vec![0x45; 40],
    };

    let ng = encode_pcapng(&[pkt1.clone(), pkt2.clone()], 2048, |ifidx| {
        format!("if{ifidx}")
    });
    // Walk every PCAPNG block and verify block_type, alignment, and matching trailing length.
    let mut off = 0usize;
    let mut block_types = Vec::new();
    while off < ng.len() {
        assert!(off + 12 <= ng.len(), "truncated block header at {off}");
        let btype = u32::from_le_bytes(ng[off..off + 4].try_into().unwrap());
        let blen = u32::from_le_bytes(ng[off + 4..off + 8].try_into().unwrap()) as usize;
        assert!(blen >= 12 && blen % 4 == 0, "invalid block len {blen}");
        assert!(off + blen <= ng.len(), "block exceeds buffer");
        let trailer =
            u32::from_le_bytes(ng[off + blen - 4..off + blen].try_into().unwrap()) as usize;
        assert_eq!(
            blen, trailer,
            "leading and trailing block lengths must match"
        );
        block_types.push(btype);
        off += blen;
    }
    // SHB, IDB(if5), EPB(pkt1), IDB(if9), EPB(pkt2)
    assert_eq!(
        block_types,
        vec![
            0x0a0d_0d0a,
            0x0000_0001,
            0x0000_0006,
            0x0000_0001,
            0x0000_0006
        ]
    );
    // Comment string is embedded in EPB options.
    assert!(
        ng.windows(b"iface=if5 dir=rx queue=2".len())
            .any(|w| w == b"iface=if5 dir=rx queue=2")
    );
    assert!(
        ng.windows(b"iface=if9 dir=tunnel-in queue=0".len())
            .any(|w| w == b"iface=if9 dir=tunnel-in queue=0")
    );

    // Standard nanosecond PCAP header + record check.
    let pcap = encode_pcap(&[pkt1], 2048, LINKTYPE_ETHERNET as u32);
    assert_eq!(&pcap[0..4], &0xa1b2_3c4du32.to_le_bytes());
    assert_eq!(pcap.len(), 24 + 16 + 64);
}

#[test]
fn capture_port_filter_rejects_non_initial_ipv4_fragments_19688() {
    // Initial fragment (MF=1, frag_offset=0) carrying a real UDP header (51820 -> 51820).
    let mut first_frag = build_eth_ipv4_udp(
        None,
        [198, 51, 100, 1],
        [198, 51, 100, 2],
        51820,
        51820,
        b"first-frag-payload",
    );
    // Set MF flag (0x2000) with fragment offset 0 at IPv4 bytes [6..8] (Eth off 14+6=20).
    first_frag[20..22].copy_from_slice(&0x2000u16.to_be_bytes());

    // Non-initial fragment (frag_offset=185) whose first 4 payload bytes happen
    // to encode the filtered ports 51820 / 51820.
    let mut later_frag = build_eth_ipv4_udp(
        None,
        [198, 51, 100, 1],
        [198, 51, 100, 2],
        51820,
        51820,
        b"later-frag-payload",
    );
    later_frag[20..22].copy_from_slice(&0x00b9u16.to_be_bytes());

    let mut port_filter = CaptureFilter::default();
    port_filter.proto = 17;
    port_filter.port = 51820;
    assert!(
        port_filter.matches_l2(&first_frag),
        "initial IPv4 fragment carries real L4 header and must match"
    );
    assert!(
        !port_filter.matches_l2(&later_frag),
        "non-initial IPv4 fragment payload must not be read as UDP ports"
    );
    // Same check on raw tunnel-inner IPv4.
    assert!(port_filter.matches_inner_ip(&first_frag[14..]));
    assert!(!port_filter.matches_inner_ip(&later_frag[14..]));

    // src_port / dst_port variants must also reject non-initial fragments.
    let mut dport_filter = CaptureFilter::default();
    dport_filter.dst_port = 51820;
    assert!(!dport_filter.matches_l2(&later_frag));

    // Port-free IP + protocol capture still matches both initial and later fragments.
    let mut proto_only = CaptureFilter::default();
    proto_only.proto = 17;
    proto_only.host = CapturePrefixFilter::parse("198.51.100.2/32").unwrap();
    assert!(proto_only.matches_l2(&first_frag));
    assert!(proto_only.matches_l2(&later_frag));
}

fn build_ipv6_udp_with_dest_opts(
    vlan_id: Option<u16>,
    include_eth: bool,
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    with_dest_opts: bool,
) -> Vec<u8> {
    let mut pkt = Vec::new();
    if include_eth {
        pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        if let Some(vid) = vlan_id {
            pkt.extend_from_slice(&0x8100u16.to_be_bytes());
            pkt.extend_from_slice(&vid.to_be_bytes());
        }
        pkt.extend_from_slice(&0x86ddu16.to_be_bytes());
    }
    let payload_len: u16 = if with_dest_opts { 8 + 12 } else { 12 };
    pkt.extend_from_slice(&[0x60, 0, 0, 0]);
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.push(if with_dest_opts { 60 } else { 17 }); // DestOpts (60) or UDP (17)
    pkt.push(64);
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    if with_dest_opts {
        // Destination Options (8 bytes): NextHeader=17 (UDP), HdrExtLen=0 (8 bytes), PadN
        pkt.extend_from_slice(&[17, 0, 1, 4, 0, 0, 0, 0]);
    }
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&12u16.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(b"test");
    pkt
}

#[test]
fn capture_ipv6_extension_header_protocol_and_port_filters_19687() {
    let src = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1).octets();
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2).octets();

    let untagged_ext = build_ipv6_udp_with_dest_opts(None, true, src, dst, 41000, 5353, true);
    let tagged_ext = build_ipv6_udp_with_dest_opts(Some(200), true, src, dst, 41000, 5353, true);
    let raw_ext = build_ipv6_udp_with_dest_opts(None, false, src, dst, 41000, 5353, true);
    let plain_udp = build_ipv6_udp_with_dest_opts(None, true, src, dst, 41000, 5353, false);

    // Protocol-only filter (UDP=17) must match across untagged, tagged, RAW, and headerless.
    let mut proto_f = CaptureFilter::default();
    proto_f.proto = 17;
    assert!(proto_f.matches_l2(&untagged_ext));
    assert!(proto_f.matches_l2(&tagged_ext));
    assert!(proto_f.matches_inner_ip(&raw_ext));
    assert!(proto_f.matches_l2(&plain_udp));

    // Port-only filter (proto=0, dst_port=5353) must resolve UDP past DestOpts.
    let mut port_only = CaptureFilter::default();
    port_only.dst_port = 5353;
    assert!(port_only.matches_l2(&untagged_ext));
    assert!(port_only.matches_l2(&tagged_ext));
    assert!(port_only.matches_inner_ip(&raw_ext));
    assert!(port_only.matches_l2(&plain_udp));

    // Wrong-port control must be rejected.
    let mut wrong_port = CaptureFilter::default();
    wrong_port.proto = 17;
    wrong_port.dst_port = 9999;
    assert!(!wrong_port.matches_l2(&untagged_ext));
    assert!(!wrong_port.matches_l2(&tagged_ext));
    assert!(!wrong_port.matches_inner_ip(&raw_ext));

    // Truncated DestOpts header must fail closed on proto/port filters,
    // while address-only filters still match the base IPv6 header.
    let truncated = &untagged_ext[..14 + 40 + 4];
    assert!(!proto_f.matches_l2(truncated));
    assert!(!port_only.matches_l2(truncated));

    let mut addr_only = CaptureFilter::default();
    addr_only.host = CapturePrefixFilter::parse("2001:db8:2::/48").unwrap();
    assert!(addr_only.matches_l2(truncated));

    // #20425: Non-initial IPv6 fragment whose Fragment NH=17 (UDP) and payload
    // begins with port 5353 must be rejected by port filters, KEPT by a
    // protocol-only UDP filter (parity with IPv4 #19688), rejected by a
    // mismatched protocol filter (TCP=6), and kept by address-only filters.
    let mut non_first_v6_frag = Vec::new();
    non_first_v6_frag.extend_from_slice(&[0x60, 0, 0, 0]);
    non_first_v6_frag.extend_from_slice(&16u16.to_be_bytes());
    non_first_v6_frag.push(44); // Fragment header
    non_first_v6_frag.push(64);
    non_first_v6_frag.extend_from_slice(&src);
    non_first_v6_frag.extend_from_slice(&dst);
    // Fragment header: NH=17 (UDP), res=0, frag_off=100 (0x0320), id=1
    non_first_v6_frag.extend_from_slice(&[17, 0, 0x03, 0x20, 0, 0, 0, 1]);
    // Payload bytes mimicking sport=41000, dport=5353
    non_first_v6_frag.extend_from_slice(&41000u16.to_be_bytes());
    non_first_v6_frag.extend_from_slice(&5353u16.to_be_bytes());
    non_first_v6_frag.extend_from_slice(&[0, 0, 0, 0]);
    assert!(!port_only.matches_inner_ip(&non_first_v6_frag));
    assert!(proto_f.matches_inner_ip(&non_first_v6_frag));
    assert!(addr_only.matches_inner_ip(&non_first_v6_frag));

    let mut tcp_proto_f = CaptureFilter::default();
    tcp_proto_f.proto = 6;
    assert!(!tcp_proto_f.matches_inner_ip(&non_first_v6_frag));

    let mut proto_and_port = CaptureFilter::default();
    proto_and_port.proto = 17;
    proto_and_port.dst_port = 5353;
    assert!(!proto_and_port.matches_inner_ip(&non_first_v6_frag));

    // Conservative fail-closed: Fragment NH=60 (Destination Options) cannot reveal
    // the terminal transport protocol on a later fragment, so proto-only must not match.
    let mut ext_after_frag = non_first_v6_frag.clone();
    ext_after_frag[40] = 60; // DestOpts after Fragment header
    assert!(!proto_f.matches_inner_ip(&ext_after_frag));
    assert!(!tcp_proto_f.matches_inner_ip(&ext_after_frag));
    assert!(addr_only.matches_inner_ip(&ext_after_frag));

    // IPv6 Authentication Header (NH=51) before UDP must match `proto=51`
    // without a port filter while rejecting port filters.
    let mut v6_ah = Vec::new();
    v6_ah.extend_from_slice(&[0x60, 0, 0, 0]);
    v6_ah.extend_from_slice(&20u16.to_be_bytes());
    v6_ah.push(51); // AH
    v6_ah.push(64);
    v6_ah.extend_from_slice(&src);
    v6_ah.extend_from_slice(&dst);
    // AH header: NH=17 (UDP), len=1 ((1+2)*4 = 12 bytes), reserved=0, SPI=1, seq=1
    v6_ah.extend_from_slice(&[17, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1]);
    // UDP header: sport=41000, dport=5353, len=8, csum=0
    v6_ah.extend_from_slice(&41000u16.to_be_bytes());
    v6_ah.extend_from_slice(&5353u16.to_be_bytes());
    v6_ah.extend_from_slice(&8u16.to_be_bytes());
    v6_ah.extend_from_slice(&0u16.to_be_bytes());
    let mut ah_f = CaptureFilter::default();
    ah_f.proto = 51;
    assert!(ah_f.matches_inner_ip(&v6_ah));
    let mut ah_port_f = ah_f.clone();
    ah_port_f.dst_port = 5353;
    assert!(!ah_port_f.matches_inner_ip(&v6_ah));
}

#[test]
fn capture_vlan_unit_scope_excludes_sibling_units_and_preserves_budget_19697() {
    let pkt_v10 = build_eth_ipv4_udp(Some(10), [10, 0, 10, 1], [10, 0, 10, 2], 40000, 80, b"v10");
    let pkt_v20 = build_eth_ipv4_udp(Some(20), [10, 0, 20, 1], [10, 0, 20, 2], 40000, 80, b"v20");
    let pkt_untagged = build_eth_ipv4_udp(None, [10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, b"plain");

    // Build QinQ frames (0x88a8/100 + 0x8100/200 vs sibling 0x88a8/100 + 0x8100/201).
    let build_qinq = |outer: u16, inner: u16| {
        let mut p = Vec::new();
        p.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        p.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        p.extend_from_slice(&0x88a8u16.to_be_bytes());
        p.extend_from_slice(&outer.to_be_bytes());
        p.extend_from_slice(&0x8100u16.to_be_bytes());
        p.extend_from_slice(&inner.to_be_bytes());
        p.extend_from_slice(&pkt_untagged[12..]);
        p
    };
    let pkt_qinq_200 = build_qinq(100, 200);
    let pkt_qinq_201 = build_qinq(100, 201);

    // Arm a count-limited (max_packets=2) RX capture scoped to VLAN 10 on shared parent ifindex 5.
    let hub = CaptureHub::new();
    let mut cfg = CaptureSessionConfig::default();
    cfg.max_packets = 2;
    cfg.timeout_secs = 30;
    cfg.filter.direction_mask = CAP_DIR_RX;
    cfg.filter.ifindexes[0] = 10;
    cfg.filter.ifindexes[1] = 5;
    cfg.filter.ifindex_count = 2;
    cfg.filter.vlan = CaptureVlanFilter {
        active: true,
        outer_vid: 10,
        inner_vid: 0,
        outer_tpid: 0,
        accept_untagged: false,
    };
    let sid = hub.arm(cfg, 1, 1_000_000_000).expect("arm vlan 10");

    // Flood sibling VLAN 20 and untagged frames on parent binding 5: none may match or consume budget.
    for i in 0..5u64 {
        assert!(!hub.capture_packet(
            0,
            5,
            0,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &pkt_v20,
            1_000_000_000 + i
        ));
        assert!(!hub.capture_packet(
            0,
            5,
            0,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &pkt_untagged,
            1_000_000_100 + i
        ));
    }
    assert!(
        hub.is_armed(),
        "sibling traffic must not exhaust VLAN 10 capture budget"
    );

    // Now VLAN 10 frames arrive on parent binding 5 and are captured cleanly.
    assert!(hub.capture_packet(
        0,
        5,
        0,
        CAP_DIR_RX,
        LINKTYPE_ETHERNET,
        &pkt_v10,
        1_000_000_200
    ));
    assert!(hub.capture_packet(
        0,
        5,
        0,
        CAP_DIR_RX,
        LINKTYPE_ETHERNET,
        &pkt_v10,
        1_000_000_300
    ));
    let drained = hub
        .drain_with_mask(Some(sid), 16, 1_000_000_400, None)
        .expect("drain");
    assert_eq!(drained.packets.len(), 2);
    assert!(drained.packets.iter().all(|p| p.data == pkt_v10));

    // QinQ unit filter selects only (0x88a8/100, 0x8100/200) and rejects (100, 201) and single-tag 100.
    let mut qf = CaptureFilter::default();
    qf.vlan = CaptureVlanFilter {
        active: true,
        outer_vid: 100,
        inner_vid: 200,
        outer_tpid: 0x88a8,
        accept_untagged: false,
    };
    assert!(qf.matches_l2(&pkt_qinq_200));
    assert!(!qf.matches_l2(&pkt_qinq_201));

    // Legacy 0x9100 outer TPID QinQ must also be parsed and matched cleanly.
    let mut pkt_qinq_9100 = pkt_qinq_200.clone();
    pkt_qinq_9100[12..14].copy_from_slice(&0x9100u16.to_be_bytes());
    let mut qf_9100 = qf.clone();
    qf_9100.vlan.outer_tpid = 0x9100;
    assert!(qf_9100.matches_l2(&pkt_qinq_9100));
    assert!(!qf.matches_l2(&pkt_qinq_9100));
    assert!(!qf.matches_l2(&build_eth_ipv4_udp(
        Some(100),
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        1,
        2,
        b"x"
    )));

    // Physical-port control (vlan.active == false) captures all units on parent ifindex 5.
    let mut phys = CaptureFilter::default();
    phys.ifindexes[0] = 5;
    phys.ifindex_count = 1;
    assert!(phys.matches_l2(&pkt_v10));
    assert!(phys.matches_l2(&pkt_v20));
    assert!(phys.matches_l2(&pkt_untagged));
    assert!(phys.matches_l2(&pkt_qinq_200));
}

#[test]
fn capture_timeout_final_nonempty_drain_is_idempotent_and_preserves_backlog_19680() {
    let hub = CaptureHub::new();
    let pkt = build_eth_ipv4_udp(None, [10, 1, 1, 1], [10, 2, 2, 2], 1234, 5678, b"tail");

    // Case 1: Single packet arrives just before timeout below max_packets=10.
    let mut cfg = CaptureSessionConfig::default();
    cfg.max_packets = 10;
    cfg.timeout_secs = 1;
    let sid1 = hub.arm(cfg.clone(), 1, 1_000_000_000).expect("arm 1");
    assert!(hub.capture_packet(0, 7, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, 1_900_000_000));

    // Poll after timeout expiry (t = 2.5s): drains the final packet, reports
    // armed=false and pending_packets=0, and releases ring storage.
    let d1 = hub
        .drain_with_mask(Some(sid1), 16, 2_500_000_000, None)
        .expect("final nonempty timeout drain");
    assert!(!d1.armed);
    assert_eq!(d1.packets.len(), 1);
    assert_eq!(d1.pending_packets, 0);
    assert_eq!(d1.captured_total, 1);

    // A follow-up session-scoped poll for sid1 must succeed with an empty
    // terminal response instead of failing with session-released error.
    let d1_term = hub
        .drain_with_mask(Some(sid1), 16, 2_600_000_000, None)
        .expect("idempotent terminal drain for completed session");
    assert!(!d1_term.armed);
    assert!(d1_term.packets.is_empty());
    assert_eq!(d1_term.pending_packets, 0);
    assert_eq!(d1_term.captured_total, 1);

    // Unrelated session IDs must still fail closed.
    assert!(
        hub.drain_with_mask(Some(sid1 + 99), 16, 2_600_000_000, None)
            .is_err()
    );

    // Case 2: Backlog of 5 packets exceeds drain budget of 2 after timeout.
    let sid2 = hub.arm(cfg, 1, 10_000_000_000).expect("arm 2");
    for i in 0..5u64 {
        assert!(hub.capture_packet(
            0,
            7,
            0,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &pkt,
            10_500_000_000 + i
        ));
    }
    // Stale sid1 must now fail closed once sid2 is active.
    assert!(
        hub.drain_with_mask(Some(sid1), 16, 11_500_000_000, None)
            .is_err()
    );

    let b1 = hub
        .drain_with_mask(Some(sid2), 2, 11_500_000_000, None)
        .expect("backlog drain 1");
    assert!(!b1.armed);
    assert_eq!(b1.packets.len(), 2);
    assert_eq!(b1.pending_packets, 3);

    let b2 = hub
        .drain_with_mask(Some(sid2), 2, 11_600_000_000, None)
        .expect("backlog drain 2");
    assert!(!b2.armed);
    assert_eq!(b2.packets.len(), 2);
    assert_eq!(b2.pending_packets, 1);

    let b3 = hub
        .drain_with_mask(Some(sid2), 2, 11_700_000_000, None)
        .expect("backlog drain 3");
    assert!(!b3.armed);
    assert_eq!(b3.packets.len(), 1);
    assert_eq!(b3.pending_packets, 0);

    let b4 = hub
        .drain_with_mask(Some(sid2), 2, 11_800_000_000, None)
        .expect("backlog terminal drain 4");
    assert!(!b4.armed);
    assert!(b4.packets.is_empty());
    assert_eq!(b4.captured_total, 5);
}

#[test]
fn capture_state_transition_is_linearizable_and_ignores_stale_release_19680() {
    use std::sync::{Arc, Barrier};

    let hub = Arc::new(CaptureHub::new());
    let pkt = build_eth_ipv4_udp(None, [10, 1, 1, 1], [10, 2, 2, 2], 1234, 5678, b"lin");

    // 1. Stale preempted worker holding Arc<ActiveCapture> from capture 1 must NOT
    //    clobber capture 2's active state or capture 2's completed tombstone.
    let mut cfg = CaptureSessionConfig::default();
    cfg.max_packets = 10;
    cfg.timeout_secs = 1;
    let sid1 = hub.arm(cfg.clone(), 1, 1_000_000_000).expect("arm 1");
    let stale_s1 = hub.load_active().expect("active 1");
    assert!(hub.capture_packet(0, 7, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, 1_100_000_000));
    let d1 = hub
        .drain_with_mask(Some(sid1), 16, 2_500_000_000, None)
        .expect("drain 1");
    assert!(!d1.armed);
    assert_eq!(d1.packets.len(), 1);

    // Arm capture 2, then simulate stale worker finishing release on capture 1.
    let sid2 = hub.arm(cfg.clone(), 1, 3_000_000_000).expect("arm 2");
    assert!(hub.capture_packet(0, 7, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, 3_100_000_000));
    assert!(hub.capture_packet(0, 7, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, 3_200_000_000));
    hub.release_active_if_idle(&stale_s1, false);
    hub.release_active_if_idle(&stale_s1, true);

    // Capture 2 must still be intact and drain both packets cleanly.
    let d2 = hub
        .drain_with_mask(Some(sid2), 16, 4_500_000_000, None)
        .expect("drain 2");
    assert!(!d2.armed);
    assert_eq!(d2.packets.len(), 2);
    assert_eq!(d2.captured_total, 2);

    // Even AFTER capture 2 is completed (disarmed), stale release of capture 1
    // must NOT clobber capture 2's completed tombstone.
    hub.release_active_if_idle(&stale_s1, false);
    hub.release_active_if_idle(&stale_s1, true);
    let d2_term = hub
        .drain_with_mask(Some(sid2), 16, 4_600_000_000, None)
        .expect("capture 2 tombstone must survive stale release of capture 1");
    assert!(!d2_term.armed);
    assert!(d2_term.packets.is_empty());
    assert_eq!(d2_term.captured_total, 2);
    assert!(
        hub.drain_with_mask(Some(sid1), 16, 4_600_000_000, None)
            .is_err(),
        "stale capture 1 must NOT overwrite capture 2 tombstone"
    );

    // 2. Concurrent expiry release + scoped drain must NEVER observe an Empty gap.
    for iter in 0..64u64 {
        let base_ns = (10 + iter * 5) * 1_000_000_000;
        let sid = hub.arm(cfg.clone(), 1, base_ns).expect("arm race");
        let barrier = Arc::new(Barrier::new(2));
        let hub_w = Arc::clone(&hub);
        let b_w = Arc::clone(&barrier);
        let exp_ns = base_ns + 2_000_000_000;
        let worker = std::thread::spawn(move || {
            b_w.wait();
            hub_w.check_expiry_with_mask(exp_ns, None);
        });
        barrier.wait();
        let res = hub.drain_with_mask(Some(sid), 16, exp_ns, None);
        worker.join().expect("worker join");
        let drained = res.expect("Active -> Completed must never expose an Empty gap");
        assert!(!drained.armed);
        assert_eq!(drained.session_id, sid);
    }
}

#[test]
fn outbound_tunnel_inner_capture_gre_and_wireguard_19679() {
    use crate::afxdp::forwarding_build::build_forwarding_state;
    use crate::afxdp::stage_profile::ObservabilityHub;
    use crate::afxdp::test_fixtures::{native_gre_snapshot, wg_outer_mtu_snapshot};
    use crate::afxdp::tx::dispatch::enqueue_pending_forwards;
    use crate::afxdp::types::{
        DebugPollCounters, ForwardingDisposition, ForwardingResolution, MirrorTargetMap,
        PendingForwardFrame, PendingForwardRequest, UserspaceDpMeta, WorkerBindingLookup,
    };
    use crate::afxdp::wg::session::{SessionRole, WgSession};
    use crate::afxdp::wg::{WgEngine, WgEngineConfig, WgPeerConfig};
    use crate::afxdp::worker::BindingWorker;
    use crate::afxdp::{
        BatchCounters, BindingLiveState, ExceptionEventRing, LocalTunnelDelivery,
        USERSPACE_META_MAGIC, USERSPACE_META_VERSION,
    };
    use crate::nat::NatDecision;
    use crate::protocol::{InterfaceSnapshot, NeighborSnapshot};
    use crate::session::SessionDecision;
    use crate::xsk_ffi::XdpDesc;
    use arc_swap::ArcSwap;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};

    const INGRESS_IFINDEX: i32 = 11;
    const GRE_IFINDEX: i32 = 362;
    const WG_IFINDEX: i32 = 400;
    const UNDERLAY_BIND_IFINDEX: i32 = 6;

    let inner_pkt = build_eth_ipv4_udp(
        None,
        [10, 0, 1, 5],
        [10, 123, 0, 10],
        41234,
        8443,
        b"inner-payload",
    );
    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: INGRESS_IFINDEX as u32,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: inner_pkt.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        flow_src_port: 41234,
        flow_dst_port: 8443,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr[..4].copy_from_slice(&[10, 0, 1, 5]);
    meta.flow_dst_addr[..4].copy_from_slice(&[10, 123, 0, 10]);

    let run_tunnel_dispatch = |forwarding: &crate::afxdp::types::ForwardingState,
                               decision: SessionDecision,
                               dir_mask: u8,
                               capture_ifindex: i32| {
        let obs = Arc::new(ObservabilityHub::new());
        let mut cfg = CaptureSessionConfig::default();
        cfg.max_packets = 16;
        cfg.timeout_secs = 30;
        cfg.filter.direction_mask = dir_mask;
        cfg.filter.ifindexes[0] = capture_ifindex;
        cfg.filter.ifindex_count = 1;
        let sid = obs.arm_capture(cfg, 2, 1_000_000_000).expect("arm");

        let mut bindings = vec![
            BindingWorker::new_for_mirror_test(0, 0, INGRESS_IFINDEX, 0),
            BindingWorker::new_for_mirror_test(1, 0, UNDERLAY_BIND_IFINDEX, 0),
        ];
        bindings[0].telemetry.observability = Some(Arc::clone(&obs));
        bindings[1].telemetry.observability = Some(Arc::clone(&obs));
        unsafe {
            bindings[0]
                .umem
                .area()
                .slice_mut_unchecked(0, inner_pkt.len())
        }
        .expect("umem")
        .copy_from_slice(&inner_pkt);

        let lookup = WorkerBindingLookup::from_bindings(&bindings);
        let mirror_targets = MirrorTargetMap::default();
        let req = PendingForwardRequest {
            target_ifindex: UNDERLAY_BIND_IFINDEX,
            target_binding_index: None,
            ingress_queue_id: 0,
            desc: XdpDesc {
                addr: 0,
                len: inner_pkt.len() as u32,
                options: 0,
            },
            meta: meta.into(),
            decision,
            nat64_reverse: None,
            apply_nat_on_fabric: false,
            expected_ports: Some((41234, 8443)),
            flow_key: None,
            cos_queue_id: None,
            cos_tx_selection_resolved: false,
            dscp_rewrite: None,
            frame: PendingForwardFrame::Live,
            overlap_admissions: None,
        };
        let mut pending = vec![req];
        let mut post_recycles = Vec::new();
        let ingress_ident = bindings[0].identity();
        let ingress_live = &*bindings[0].live as *const BindingLiveState;
        let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
            Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let worker_commands_by_id = BTreeMap::new();
        let mut dbg = DebugPollCounters::default();
        let (left, rest) = bindings.split_at_mut(0);
        let (ingress, right) = rest.split_first_mut().expect("ingress");

        enqueue_pending_forwards(
            left,
            0,
            ingress,
            right,
            &lookup,
            &mirror_targets,
            &mut pending,
            &mut post_recycles,
            1_000_000_100,
            forwarding,
            None,
            &ingress_ident,
            unsafe { &*ingress_live },
            None,
            &local_tunnel_deliveries,
            &recent_exceptions,
            &mut dbg,
            &mut BatchCounters::default(),
            0,
            &worker_commands_by_id,
        );
        let outer_frames: Vec<Vec<u8>> = bindings[1]
            .tx_pipeline
            .pending_tx_local
            .drain(..)
            .map(|r| r.bytes.to_vec())
            .collect();
        let drained = obs
            .drain_capture(Some(sid), 16, 1_000_000_200)
            .expect("drain");
        (drained.packets, outer_frames)
    };

    // 1. GRE native tunnel with SNAT on inner packet (10.0.1.5:41234 -> 10.99.0.1:50001).
    let mut gre_snap = native_gre_snapshot(true);
    gre_snap.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/1.0".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: INGRESS_IFINDEX,
        mtu: 1500,
        hardware_addr: "02:bf:72:00:11:01".to_string(),
        ..Default::default()
    });
    let gre_fwd = build_forwarding_state(&gre_snap);
    let gre_dec = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: GRE_IFINDEX,
            tx_ifindex: UNDERLAY_BIND_IFINDEX,
            tunnel_endpoint_id: 1,
            next_hop: None,
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
            tx_vlan_id: 80,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 12,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))),
            rewrite_src_port: Some(50001),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let (gre_inner_caps, gre_outer) =
        run_tunnel_dispatch(&gre_fwd, gre_dec, CAP_DIR_TUNNEL_OUT, GRE_IFINDEX);
    assert_eq!(gre_outer.len(), 1, "expected 1 outer GRE Ethernet frame");
    assert_eq!(
        gre_inner_caps.len(),
        1,
        "outbound GRE tunnel-inner capture must emit exactly 1 RAW inner packet"
    );
    let cap_gre = &gre_inner_caps[0];
    assert_eq!(cap_gre.direction, CAP_DIR_TUNNEL_OUT);
    assert_eq!(cap_gre.link_type, LINKTYPE_RAW);
    assert_eq!(cap_gre.ifindex, GRE_IFINDEX);
    assert_eq!(cap_gre.data[0] >> 4, 4, "inner packet must be RAW IPv4");
    assert_eq!(
        &cap_gre.data[12..16],
        &[10, 99, 0, 1],
        "inner src IP must carry post-NAT tuple"
    );
    assert_eq!(&cap_gre.data[16..20], &[10, 123, 0, 10]);
    assert_eq!(
        u16::from_be_bytes([cap_gre.data[20], cap_gre.data[21]]),
        50001
    );
    assert_eq!(
        u16::from_be_bytes([cap_gre.data[22], cap_gre.data[23]]),
        8443
    );
    // Outer Ethernet frame carries outer VLAN/IPv6+GRE, distinct from RAW inner.
    assert_ne!(gre_outer[0], cap_gre.data);

    // 2. WireGuard native tunnel outbound inner capture.
    let mut wg_snap = wg_outer_mtu_snapshot();
    wg_snap.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/1.0".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: INGRESS_IFINDEX,
        mtu: 1500,
        hardware_addr: "02:bf:72:00:11:01".to_string(),
        ..Default::default()
    });
    wg_snap.neighbors = vec![NeighborSnapshot {
        interface: "ge-0-0-2.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "172.16.80.1".to_string(),
        mac: "00:11:22:33:44:55".to_string(),
        state: "reachable".to_string(),
        router: true,
        ..Default::default()
    }];
    let mut wg_fwd = build_forwarding_state(&wg_snap);
    let kp_init = snow::Builder::new(crate::afxdp::wg::WG_NOISE_PATTERN.parse().unwrap())
        .generate_keypair()
        .unwrap();
    let kp_resp = snow::Builder::new(crate::afxdp::wg::WG_NOISE_PATTERN.parse().unwrap())
        .generate_keypair()
        .unwrap();
    let mut init_priv = [0u8; 32];
    let mut init_pub = [0u8; 32];
    let mut resp_priv = [0u8; 32];
    let mut resp_pub = [0u8; 32];
    init_priv.copy_from_slice(&kp_init.private);
    init_pub.copy_from_slice(&kp_init.public);
    resp_priv.copy_from_slice(&kp_resp.private);
    resp_pub.copy_from_slice(&kp_resp.public);
    let peer_ep: SocketAddr = "203.0.113.7:51820".parse().unwrap();
    let init_engine = WgEngine::new(WgEngineConfig {
        local_private_key: init_priv.into(),
        listen_port: 51820,
        peers: vec![WgPeerConfig {
            pubkey: resp_pub,
            endpoint: Some(peer_ep),
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["10.123.0.0/24".parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });
    let resp_engine = WgEngine::new(WgEngineConfig {
        local_private_key: resp_priv.into(),
        listen_port: 51820,
        peers: vec![WgPeerConfig {
            pubkey: init_pub,
            endpoint: None,
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            preshared_key: [0u8; 32].into(),
        }],
    });
    let mut init_hs = init_engine.build_initiator_handshake(&resp_pub).unwrap();
    let mut resp_hs = resp_engine.build_responder_handshake().unwrap();
    let mut hs_buf = [0u8; 1024];
    let mut hs_sink = [0u8; 1024];
    let n1 = init_hs.write_message(&[], &mut hs_buf).unwrap();
    resp_hs.read_message(&hs_buf[..n1], &mut hs_sink).unwrap();
    let n2 = resp_hs.write_message(&[], &mut hs_buf).unwrap();
    init_hs.read_message(&hs_buf[..n2], &mut hs_sink).unwrap();
    let init_xport = init_hs.into_stateless_transport_mode().unwrap();
    let wg_now = crate::afxdp::wg::counters::monotonic_now_ns();
    init_engine
        .install_session(
            &resp_pub,
            Arc::new(WgSession::new_with_role(
                init_xport,
                0x1111_2222,
                0x3333_4444,
                resp_pub,
                SessionRole::Initiator,
                wg_now,
            )),
        )
        .unwrap();
    wg_fwd.wg_engines.insert(1, Arc::new(init_engine));

    let wg_dec = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: WG_IFINDEX,
            tx_ifindex: UNDERLAY_BIND_IFINDEX,
            tunnel_endpoint_id: 1,
            next_hop: None,
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
            tx_vlan_id: 80,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 12,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let (wg_inner_caps, wg_outer) =
        run_tunnel_dispatch(&wg_fwd, wg_dec, CAP_DIR_TUNNEL_INNER, WG_IFINDEX);
    assert_eq!(
        wg_outer.len(),
        1,
        "expected 1 outer WireGuard Ethernet frame"
    );
    assert_eq!(
        wg_inner_caps.len(),
        1,
        "bidirectional tunnel-inner capture must include outbound WireGuard RAW inner packet"
    );
    let cap_wg = &wg_inner_caps[0];
    assert_eq!(cap_wg.direction, CAP_DIR_TUNNEL_OUT);
    assert_eq!(cap_wg.link_type, LINKTYPE_RAW);
    assert_eq!(cap_wg.ifindex, WG_IFINDEX);
    assert_eq!(&cap_wg.data[12..16], &[10, 0, 1, 5]);
    assert_eq!(&cap_wg.data[16..20], &[10, 123, 0, 10]);
    assert_eq!(
        u16::from_be_bytes([cap_wg.data[20], cap_wg.data[21]]),
        41234
    );
    assert_eq!(u16::from_be_bytes([cap_wg.data[22], cap_wg.data[23]]), 8443);
}

#[test]
fn outbound_tunnel_inner_capture_xlate64_gre_19679() {
    use crate::afxdp::ObservabilityHub;
    use crate::afxdp::forwarding_build::build_forwarding_state;
    use crate::afxdp::test_fixtures::native_gre_snapshot;
    use crate::afxdp::tx::dispatch::enqueue_pending_forwards;
    use crate::afxdp::types::{
        ForwardingDisposition, ForwardingResolution, MirrorTargetMap, PendingForwardFrame,
        PendingForwardRequest, UserspaceDpMeta, WorkerBindingLookup,
    };
    use crate::afxdp::worker::BindingWorker;
    use crate::afxdp::{
        BatchCounters, BindingLiveState, DebugPollCounters, ExceptionEventRing,
        LocalTunnelDelivery, USERSPACE_META_MAGIC, USERSPACE_META_VERSION,
    };
    use crate::nat::NatDecision;
    use crate::protocol::InterfaceSnapshot;
    use crate::session::SessionDecision;
    use crate::xsk_ffi::xdp::XdpDesc;
    use arc_swap::ArcSwap;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};

    const INGRESS_IFINDEX: i32 = 11;
    const GRE_IFINDEX: i32 = 362;
    const UNDERLAY_BIND_IFINDEX: i32 = 6;

    // Build Ethernet + IPv6 + UDP packet destined to NAT64 prefix 64:ff9b::10.123.0.10.
    let src6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
    let dst6: [u8; 16] = [
        0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 10, 123, 0, 10,
    ];
    let mut v6_pkt = Vec::new();
    v6_pkt.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x11, 0x01]);
    v6_pkt.extend_from_slice(&[0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    v6_pkt.extend_from_slice(&0x86ddu16.to_be_bytes());
    let payload = b"nat64-gre";
    let udp_len = (8 + payload.len()) as u16;
    v6_pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    v6_pkt.extend_from_slice(&udp_len.to_be_bytes());
    v6_pkt.push(17); // UDP
    v6_pkt.push(64); // hop limit
    v6_pkt.extend_from_slice(&src6);
    v6_pkt.extend_from_slice(&dst6);
    v6_pkt.extend_from_slice(&42000u16.to_be_bytes());
    v6_pkt.extend_from_slice(&5353u16.to_be_bytes());
    v6_pkt.extend_from_slice(&udp_len.to_be_bytes());
    v6_pkt.extend_from_slice(&0u16.to_be_bytes());
    v6_pkt.extend_from_slice(payload);

    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 54,
        addr_family: libc::AF_INET6 as u8,
        protocol: 17,
        pkt_len: v6_pkt.len() as u16,
        ingress_ifindex: INGRESS_IFINDEX as u32,
        flow_src_port: 42000,
        flow_dst_port: 5353,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr = src6;
    meta.flow_dst_addr = dst6;

    let mut gre_snap = native_gre_snapshot(true);
    gre_snap.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/1.0".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: INGRESS_IFINDEX,
        mtu: 1500,
        hardware_addr: "02:bf:72:00:11:01".to_string(),
        ..Default::default()
    });
    let gre_fwd = build_forwarding_state(&gre_snap);

    let obs = Arc::new(ObservabilityHub::new());
    let mut cfg = CaptureSessionConfig::default();
    cfg.max_packets = 16;
    cfg.timeout_secs = 30;
    cfg.filter.direction_mask = CAP_DIR_TUNNEL_OUT;
    cfg.filter.ifindexes[0] = GRE_IFINDEX;
    cfg.filter.ifindex_count = 1;
    let sid = obs.arm_capture(cfg, 2, 1_000_000_000).expect("arm");

    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, INGRESS_IFINDEX, 0),
        BindingWorker::new_for_mirror_test(1, 0, UNDERLAY_BIND_IFINDEX, 0),
    ];
    bindings[0].telemetry.observability = Some(Arc::clone(&obs));
    bindings[1].telemetry.observability = Some(Arc::clone(&obs));
    unsafe { bindings[0].umem.area().slice_mut_unchecked(0, v6_pkt.len()) }
        .expect("umem")
        .copy_from_slice(&v6_pkt);

    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: GRE_IFINDEX,
            tx_ifindex: UNDERLAY_BIND_IFINDEX,
            tunnel_endpoint_id: 1,
            next_hop: None,
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
            tx_vlan_id: 80,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 12,
        },
        nat: NatDecision {
            nat64: true,
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 7))),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 123, 0, 10))),
            rewrite_src_port: Some(51007),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };

    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut pending = vec![PendingForwardRequest {
        target_ifindex: UNDERLAY_BIND_IFINDEX,
        target_binding_index: None,
        ingress_queue_id: 0,
        desc: XdpDesc {
            addr: 0,
            len: v6_pkt.len() as u32,
            options: 0,
        },
        meta: meta.into(),
        decision,
        nat64_reverse: None,
        apply_nat_on_fabric: false,
        expected_ports: Some((42000, 5353)),
        flow_key: None,
        cos_queue_id: None,
        cos_tx_selection_resolved: false,
        dscp_rewrite: Some(46),
        frame: PendingForwardFrame::Live,
        overlap_admissions: None,
    }];
    let mut post_recycles = Vec::new();
    let ingress_ident = bindings[0].identity();
    let ingress_live = &*bindings[0].live as *const BindingLiveState;
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let worker_commands_by_id = BTreeMap::new();
    let mut dbg = DebugPollCounters::default();
    let (left, rest) = bindings.split_at_mut(0);
    let (ingress, right) = rest.split_first_mut().expect("ingress");

    enqueue_pending_forwards(
        left,
        0,
        ingress,
        right,
        &lookup,
        &mirror_targets,
        &mut pending,
        &mut post_recycles,
        1_000_000_100,
        &gre_fwd,
        None,
        &ingress_ident,
        unsafe { &*ingress_live },
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        &mut BatchCounters::default(),
        0,
        &worker_commands_by_id,
    );
    assert_eq!(bindings[1].tx_pipeline.pending_tx_local.len(), 1);
    let drained = obs
        .drain_capture(Some(sid), 16, 1_000_000_200)
        .expect("drain");
    assert_eq!(drained.packets.len(), 1);
    let cap = &drained.packets[0];
    assert_eq!(cap.direction, CAP_DIR_TUNNEL_OUT);
    assert_eq!(cap.link_type, LINKTYPE_RAW);
    assert_eq!(cap.ifindex, GRE_IFINDEX);
    // Must be the TRANSLATED IPv4 inner packet, NOT raw untranslated IPv6.
    assert_eq!(cap.data[0] >> 4, 4, "NAT64 inner capture must emit IPv4");
    assert_eq!(cap.data[1] >> 2, 46, "DSCP rewrite must be reflected");
    assert_eq!(cap.data[8], 63, "hop limit -> TTL must be decremented");
    assert_eq!(&cap.data[12..16], &[10, 99, 0, 7]);
    assert_eq!(&cap.data[16..20], &[10, 123, 0, 10]);
    assert_eq!(u16::from_be_bytes([cap.data[20], cap.data[21]]), 51007);
    assert_eq!(u16::from_be_bytes([cap.data[22], cap.data[23]]), 5353);
}

#[test]
fn capture_defers_completed_until_in_flight_writer_publishes_20698() {
    use std::sync::{Arc, Barrier};

    let hub = Arc::new(CaptureHub::new());
    let start_ns = 1_000_000_000u64;
    let sid = hub
        .arm(
            CaptureSessionConfig {
                timeout_secs: 2,
                lease_timeout_ns: 60_000_000_000,
                max_packets: 0,
                ..Default::default()
            },
            2,
            start_ns,
        )
        .expect("arm capture");
    let pkt = build_eth_ipv4_udp(None, [10, 0, 0, 1], [10, 0, 0, 2], 40000, 5353, b"final-pkt");

    let entered_push = Arc::new(Barrier::new(2));
    let release_push = Arc::new(Barrier::new(2));
    let hub_w = Arc::clone(&hub);
    let entered_w = Arc::clone(&entered_push);
    let release_w = Arc::clone(&release_push);
    let pkt_w = pkt.clone();

    let writer = std::thread::spawn(move || {
        hub_w.capture_packet_with_hooks(
            0,
            10,
            0,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &pkt_w,
            start_ns + 500_000_000,
            None,
            || {},
            || {
                // Pause immediately BEFORE ring head Release store.
                entered_w.wait();
                release_w.wait();
            },
        )
    });

    entered_push.wait();

    // Expire and drain while writer is paused mid-copy before head publication.
    let expire_ns = start_ns + 3_000_000_000;
    let d1 = hub
        .drain_with_mask(Some(sid), 64, expire_ns, None)
        .expect("drain 1 while writer in flight");
    assert!(!d1.armed, "session must be disarmed after deadline expiry");
    assert_eq!(d1.packets.len(), 0);
    assert!(
        d1.pending_packets >= 1,
        "#20698: drain must report pending_packets >= 1 while an admitted writer is in flight"
    );

    // Release writer so it publishes its head and finishes.
    release_push.wait();
    assert!(
        writer.join().expect("writer join"),
        "admitted writer must complete publication"
    );

    // Second scoped drain must retrieve the exact final packet and then transition Completed.
    let d2 = hub
        .drain_with_mask(Some(sid), 64, expire_ns + 1_000_000, None)
        .expect("drain 2 after writer finishes");
    assert!(!d2.armed);
    assert_eq!(
        d2.packets.len(),
        1,
        "#20698: final accepted packet must be delivered by scoped drain, never lost on retired ring"
    );
    assert_eq!(d2.captured_total, 1);
    assert_eq!(d2.pending_packets, 0);

    // Third scoped drain sees terminal Completed tombstone with matching total.
    let d3 = hub
        .drain_with_mask(Some(sid), 64, expire_ns + 2_000_000, None)
        .expect("drain 3 completed summary");
    assert!(!d3.armed);
    assert!(d3.packets.is_empty());
    assert_eq!(d3.captured_total, 1);
    assert_eq!(d3.pending_packets, 0);
}

#[test]
fn capture_max_packets_one_atomic_reservation_allows_single_winner_20829() {
    use std::sync::{Arc, Barrier};

    // 1. Two producers synchronized immediately before budget reservation on max_packets=1.
    let hub = Arc::new(CaptureHub::new());
    let start_ns = 1_000_000_000u64;
    let sid = hub
        .arm(
            CaptureSessionConfig {
                max_packets: 1,
                timeout_secs: 60,
                lease_timeout_ns: 60_000_000_000,
                ..Default::default()
            },
            2,
            start_ns,
        )
        .expect("arm max_packets=1");
    let pkt = build_eth_ipv4_udp(None, [10, 0, 0, 1], [10, 0, 0, 2], 40001, 5353, b"one-slot");
    let barrier = Arc::new(Barrier::new(2));

    let mut handles = Vec::new();
    for worker_id in 0u32..2 {
        let h = Arc::clone(&hub);
        let b = Arc::clone(&barrier);
        let p = pkt.clone();
        handles.push(std::thread::spawn(move || {
            h.capture_packet_with_hooks(
                worker_id,
                10,
                worker_id,
                CAP_DIR_RX,
                LINKTYPE_ETHERNET,
                &p,
                start_ns + 1_000,
                None,
                || {
                    b.wait();
                },
                || {},
            )
        }));
    }
    let wins: usize = handles
        .into_iter()
        .map(|h| usize::from(h.join().expect("join")))
        .sum();
    assert_eq!(
        wins, 1,
        "#20829: exactly one worker may claim the single max_packets=1 budget credit"
    );
    let drained = hub
        .drain_with_mask(Some(sid), 16, start_ns + 2_000, None)
        .expect("drain");
    assert_eq!(drained.packets.len(), 1);
    assert_eq!(drained.captured_total, 1);
    assert!(!drained.armed);

    // 2. Control: full worker ring releases its failed reservation so another worker can still claim it.
    // CaptureWorkerRing enforces a minimum capacity of 8 slots.
    let hub_full = CaptureHub::new();
    let sid_full = hub_full
        .arm(
            CaptureSessionConfig {
                max_packets: 9,
                ring_capacity: 8,
                timeout_secs: 60,
                lease_timeout_ns: 60_000_000_000,
                ..Default::default()
            },
            2,
            start_ns,
        )
        .expect("arm full ring control");
    for i in 0..8u64 {
        assert!(hub_full.capture_packet(
            0,
            10,
            0,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &pkt,
            start_ns + 10 + i,
        ));
    }
    // Worker 0's ring (capacity 8) is now full -> push fails and MUST return reserved credit.
    assert!(!hub_full.capture_packet(0, 10, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, start_ns + 20));
    // Worker 1 can still claim the remaining 9th credit.
    assert!(hub_full.capture_packet(1, 10, 1, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, start_ns + 30));
    let d_full = hub_full
        .drain_with_mask(Some(sid_full), 16, start_ns + 40, None)
        .expect("drain full control");
    assert_eq!(d_full.packets.len(), 9);
    assert_eq!(d_full.captured_total, 9);
    assert_eq!(d_full.dropped_total, 1);

    // 2b. Concurrent 2-worker ring-full credit release (#20829 review P1):
    // Worker 0 (full 8-slot ring) reserves the final 9th credit and pauses
    // BEFORE its push fails; Worker 1 concurrently hits `reserved_total >= max_packets`
    // and returns `false` WITHOUT prematurely closing/disarming the session.
    // Once Worker 0's push fails and returns the credit, Worker 1 retries and succeeds.
    let hub_race = Arc::new(CaptureHub::new());
    let sid_race = hub_race
        .arm(
            CaptureSessionConfig {
                max_packets: 9,
                ring_capacity: 8,
                timeout_secs: 60,
                lease_timeout_ns: 60_000_000_000,
                ..Default::default()
            },
            2,
            start_ns,
        )
        .expect("arm concurrent ring-full race");
    for i in 0..8u64 {
        assert!(hub_race.capture_packet(
            0,
            10,
            0,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &pkt,
            start_ns + 10 + i,
        ));
    }
    // Wait until worker 0 has reserved slot 9? Worker 0's ring is full, so
    // `before_head_publish` won't fire on worker 0; instead synchronize via
    // `before_reserve` + ordering: worker 0 reserves first, then worker 1 observes
    // `reserved_total == 9` while worker 0 is inside `push_with_pre_head_hook`,
    // or deterministically run 64 parallel rounds with a barrier at `before_reserve`
    // and assert the session ALWAYS captures 9 packets (never prematurely disarms at 8).
    let b_race = Arc::new(Barrier::new(2));
    let h0 = Arc::clone(&hub_race);
    let b0 = Arc::clone(&b_race);
    let p0 = pkt.clone();
    let t0 = std::thread::spawn(move || {
        h0.capture_packet_with_hooks(
            0,
            10,
            0,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &p0,
            start_ns + 50,
            None,
            || {
                b0.wait();
            },
            || {},
        )
    });
    let h1 = Arc::clone(&hub_race);
    let b1 = Arc::clone(&b_race);
    let p1 = pkt.clone();
    let t1 = std::thread::spawn(move || {
        let first = h1.capture_packet_with_hooks(
            1,
            10,
            1,
            CAP_DIR_RX,
            LINKTYPE_ETHERNET,
            &p1,
            start_ns + 50,
            None,
            || {
                b1.wait();
            },
            || {},
        );
        first
    });
    let w0_ok = t0.join().expect("w0");
    let w1_ok = t1.join().expect("w1");
    assert!(!w0_ok, "worker 0 full ring push must fail");
    if !w1_ok {
        // Worker 0 held the 9th reservation while worker 1 saw `reserved_total == 9`.
        // Because worker 1 did NOT prematurely close/disarm the session, retrying
        // after worker 0 released its credit MUST succeed!
        assert!(
            hub_race.is_armed(),
            "#20829: seeing reserved_total >= max_packets must not disarm while credit may be released"
        );
        assert!(
            hub_race.capture_packet(1, 10, 1, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, start_ns + 60),
            "#20829: retry on worker 1 must succeed after worker 0 releases failed ring-full credit"
        );
    }
    let d_race = hub_race
        .drain_with_mask(Some(sid_race), 16, start_ns + 70, None)
        .expect("drain race");
    assert_eq!(d_race.packets.len(), 9);
    assert_eq!(d_race.captured_total, 9);
    assert!(!d_race.armed);

    // 3. Control: unlimited mode (max_packets = 0) admits packets across both workers freely.
    let hub_unlim = CaptureHub::new();
    let sid_unlim = hub_unlim
        .arm(
            CaptureSessionConfig {
                max_packets: 0,
                timeout_secs: 60,
                lease_timeout_ns: 60_000_000_000,
                ..Default::default()
            },
            2,
            start_ns,
        )
        .expect("arm unlimited");
    assert!(hub_unlim.capture_packet(0, 10, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, start_ns + 10));
    assert!(hub_unlim.capture_packet(1, 10, 1, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, start_ns + 20));
    let d_unlim = hub_unlim
        .drain_with_mask(Some(sid_unlim), 16, start_ns + 30, None)
        .expect("drain unlimited");
    assert_eq!(d_unlim.packets.len(), 2);
    assert!(d_unlim.armed);
}

#[test]
fn capture_late_drain_expires_elapsed_lease_before_renewal_20836() {
    let start_ns = 10_000_000_000u64;
    let lease_ns = 2_000_000_000u64; // 2 s lease
    let pkt = build_eth_ipv4_udp(None, [10, 0, 0, 1], [10, 0, 0, 2], 40002, 5353, b"lease-pkt");

    // 1. Drain at EXACTLY lease expiry (2s) with 60s hard deadline and NO intervening worker tick:
    //    must disarm while still draining already-published packets.
    let hub = CaptureHub::new();
    let sid = hub
        .arm(
            CaptureSessionConfig {
                timeout_secs: 60,
                lease_timeout_ns: lease_ns,
                max_packets: 0,
                ..Default::default()
            },
            1,
            start_ns,
        )
        .expect("arm lease expiry");
    assert!(hub.capture_packet(0, 10, 0, CAP_DIR_RX, LINKTYPE_ETHERNET, &pkt, start_ns + 100));
    let res = hub
        .drain_with_mask(Some(sid), 16, start_ns + lease_ns, None)
        .expect("late drain");
    assert!(
        !res.armed,
        "#20836: drain at exact lease boundary must expire and disarm rather than renew"
    );
    assert_eq!(
        res.packets.len(),
        1,
        "#20836: already-published packets must still drain on lease-expiry poll"
    );

    // 2. Control: poll 1 ns BEFORE lease expiry renews the lease and keeps capture armed.
    let hub_ok = CaptureHub::new();
    let sid_ok = hub_ok
        .arm(
            CaptureSessionConfig {
                timeout_secs: 60,
                lease_timeout_ns: lease_ns,
                max_packets: 0,
                ..Default::default()
            },
            1,
            start_ns,
        )
        .expect("arm lease renewal control");
    let before_expiry = start_ns + lease_ns - 1;
    let r1 = hub_ok
        .drain_with_mask(Some(sid_ok), 16, before_expiry, None)
        .expect("timely drain");
    assert!(r1.armed, "poll just before lease boundary must renew and keep armed");
    let r2 = hub_ok
        .drain_with_mask(Some(sid_ok), 16, before_expiry + lease_ns - 1, None)
        .expect("second timely drain");
    assert!(r2.armed, "renewed lease must stay armed for another full lease window");
}
