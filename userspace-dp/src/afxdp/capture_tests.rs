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

    // Non-initial IPv6 fragment whose payload begins with port 5353 must be rejected
    // by port filters, while address-only filter still matches.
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
    assert!(!proto_f.matches_inner_ip(&non_first_v6_frag));
    assert!(addr_only.matches_inner_ip(&non_first_v6_frag));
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
