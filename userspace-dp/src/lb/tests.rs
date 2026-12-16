use super::dnat::{LB_DNAT_IDLE_NS, LB_DNAT_TCP_ESTABLISHED_IDLE_NS};
use super::maglev::{MAGLEV_M, MaglevTableCache, build_maglev_table, maglev_id_v4, maglev_id_v6};
use super::packet::{
    LbPacketError, encap_dsr_ipip_v4, encap_dsr_ipip_v6, ipv4_header_checksum, rewrite_dnat_v4,
    rewrite_dnat_v6, rewrite_dsr_l2,
};
use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn full_l4_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u32::from(u16::from_be_bytes([s[0], s[1]]));
    sum += u32::from(u16::from_be_bytes([s[2], s[3]]));
    sum += u32::from(u16::from_be_bytes([d[0], d[1]]));
    sum += u32::from(u16::from_be_bytes([d[2], d[3]]));
    sum += u32::from(proto);
    sum += l4.len() as u32;
    let mut i = 0;
    while i + 1 < l4.len() {
        sum += u32::from(u16::from_be_bytes([l4[i], l4[i + 1]]));
        i += 2;
    }
    if i < l4.len() {
        sum += u32::from(l4[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if proto == PROTO_UDP && res == 0 {
        0xffff
    } else {
        res
    }
}

fn full_l4_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, l4: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let len = l4.len() as u32;
    sum += len >> 16;
    sum += len & 0xffff;
    sum += u32::from(proto);
    let mut i = 0;
    while i + 1 < l4.len() {
        sum += u32::from(u16::from_be_bytes([l4[i], l4[i + 1]]));
        i += 2;
    }
    if i < l4.len() {
        sum += u32::from(l4[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if proto == PROTO_UDP && res == 0 {
        0xffff
    } else {
        res
    }
}

fn build_v4_tcp_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    tcp_flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 20 + 20 + payload.len();
    let mut frame = vec![0u8; 14 + total_len];
    frame[0..6].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip = &mut frame[14..34];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[6] = 0x40; // DF
    ip[8] = 64;
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_header_checksum(ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let l4_off = 34;
    frame[l4_off..l4_off + 2].copy_from_slice(&sport.to_be_bytes());
    frame[l4_off + 2..l4_off + 4].copy_from_slice(&dport.to_be_bytes());
    frame[l4_off + 12] = 0x50; // data offset = 5 (20 bytes)
    frame[l4_off + 13] = tcp_flags;
    frame[l4_off + 14..l4_off + 16].copy_from_slice(&65535u16.to_be_bytes());
    frame[l4_off + 20..].copy_from_slice(payload);

    let tcp_csum = full_l4_checksum_v4(src_ip, dst_ip, PROTO_TCP, &frame[l4_off..]);
    frame[l4_off + 16..l4_off + 18].copy_from_slice(&tcp_csum.to_be_bytes());
    frame
}

fn build_v6_tcp_frame(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    sport: u16,
    dport: u16,
    tcp_flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let payload_len = 20 + payload.len();
    let mut frame = vec![0u8; 14 + 40 + payload_len];
    frame[0..6].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());

    let ip6 = &mut frame[14..54];
    ip6[0] = 0x60;
    ip6[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    ip6[6] = PROTO_TCP;
    ip6[7] = 64;
    ip6[8..24].copy_from_slice(&src_ip.octets());
    ip6[24..40].copy_from_slice(&dst_ip.octets());

    let l4_off = 54;
    frame[l4_off..l4_off + 2].copy_from_slice(&sport.to_be_bytes());
    frame[l4_off + 2..l4_off + 4].copy_from_slice(&dport.to_be_bytes());
    frame[l4_off + 12] = 0x50;
    frame[l4_off + 13] = tcp_flags;
    frame[l4_off + 14..l4_off + 16].copy_from_slice(&65535u16.to_be_bytes());
    frame[l4_off + 20..].copy_from_slice(payload);

    let tcp_csum = full_l4_checksum_v6(src_ip, dst_ip, PROTO_TCP, &frame[l4_off..]);
    frame[l4_off + 16..l4_off + 18].copy_from_slice(&tcp_csum.to_be_bytes());
    frame
}

#[test]
fn maglev_uniformity_under_2_percent_skew() {
    let n = 10usize;
    let ids: Vec<u32> = (0..n)
        .map(|i| maglev_id_v4(Ipv4Addr::new(10, 0, 1, (i + 1) as u8)))
        .collect();
    let weights = vec![100u16; n];
    let table = build_maglev_table(&ids, &weights).expect("non-empty Maglev table");
    assert_eq!(table.len(), MAGLEV_M);

    let mut counts = vec![0usize; n];
    for &slot in table.iter() {
        counts[slot as usize] += 1;
    }
    let expected = MAGLEV_M as f64 / n as f64;
    for (i, &c) in counts.iter().enumerate() {
        let skew = ((c as f64) - expected).abs() / expected;
        assert!(
            skew < 0.02,
            "backend {i} count={c} expected={expected:.1} skew={:.4} exceeds 2%",
            skew
        );
    }
}

#[test]
fn maglev_minimal_disruption_on_single_backend_drop() {
    // Test with N=100 backends: dropping 1 backend must move < 1% of surviving
    // backends' slots, and total slot churn must stay near the theoretical ~1/N (~1%).
    let n = 100usize;
    let all_ips: Vec<Ipv4Addr> = (0..n)
        .map(|i| Ipv4Addr::new(10, 10, (i / 250) as u8, (i % 250 + 1) as u8))
        .collect();
    let ids_before: Vec<u32> = all_ips.iter().map(|&ip| maglev_id_v4(ip)).collect();
    let weights_before = vec![100u16; n];
    let t_before = build_maglev_table(&ids_before, &weights_before).expect("before table");

    // Drop backend 37.
    let dropped_ip = all_ips[37];
    let ips_after: Vec<Ipv4Addr> = all_ips
        .iter()
        .copied()
        .filter(|&ip| ip != dropped_ip)
        .collect();
    let ids_after: Vec<u32> = ips_after.iter().map(|&ip| maglev_id_v4(ip)).collect();
    let weights_after = vec![100u16; n - 1];
    let t_after = build_maglev_table(&ids_after, &weights_after).expect("after table");

    let mut surviving_total = 0usize;
    let mut surviving_moved = 0usize;
    for slot in 0..MAGLEV_M {
        let before_ip = all_ips[t_before[slot] as usize];
        let after_ip = ips_after[t_after[slot] as usize];
        if before_ip != dropped_ip {
            surviving_total += 1;
            if before_ip != after_ip {
                surviving_moved += 1;
            }
        }
    }
    let surviving_churn = surviving_moved as f64 / surviving_total as f64;
    assert!(
        surviving_churn < 0.01,
        "surviving backend churn {:.4}% ({surviving_moved}/{surviving_total}) must be < 1%",
        surviving_churn * 100.0
    );
}

#[test]
fn maglev_weighted_distribution_and_drain_zero() {
    let ips = [
        Ipv4Addr::new(10, 0, 2, 1),
        Ipv4Addr::new(10, 0, 2, 2),
        Ipv4Addr::new(10, 0, 2, 3),
        Ipv4Addr::new(10, 0, 2, 4), // drained (weight 0)
    ];
    let ids: Vec<u32> = ips.iter().map(|&ip| maglev_id_v4(ip)).collect();
    let weights = [100u16, 200u16, 500u16, 0u16];
    let table = build_maglev_table(&ids, &weights).expect("weighted table");

    let mut counts = [0usize; 4];
    for &idx in table.iter() {
        counts[idx as usize] += 1;
    }
    assert_eq!(counts[3], 0, "weight=0 backend must receive 0 Maglev slots");

    let total_w = 800.0;
    for (i, &w) in [100.0, 200.0, 500.0].iter().enumerate() {
        let expected_ratio = w / total_w;
        let actual_ratio = counts[i] as f64 / MAGLEV_M as f64;
        assert!(
            (actual_ratio - expected_ratio).abs() < 0.005,
            "backend {i}: actual={actual_ratio:.4} expected={expected_ratio:.4}"
        );
    }

    // All-drained returns None.
    assert!(build_maglev_table(&ids, &[0, 0, 0, 0]).is_none());
}

#[test]
fn maglev_large_coprime_weights_remain_proportional_19716() {
    let ids = [
        maglev_id_v4(Ipv4Addr::new(10, 0, 3, 1)),
        maglev_id_v4(Ipv4Addr::new(10, 0, 3, 2)),
        maglev_id_v4(Ipv4Addr::new(10, 0, 3, 3)),
    ];

    // Forward order: [65535, 65534, 0] -> near-50/50 split and 0 for drained backend.
    let fwd = build_maglev_table(&ids, &[65535, 65534, 0]).expect("fwd table");
    let mut fwd_counts = [0usize; 3];
    for &slot in fwd.iter() {
        fwd_counts[slot as usize] += 1;
    }
    assert_eq!(fwd_counts[2], 0, "drained backend must receive 0 slots");
    assert_eq!(fwd_counts[0] + fwd_counts[1], MAGLEV_M);
    assert!(
        fwd_counts[0].abs_diff(fwd_counts[1]) <= 2,
        "nearly equal large coprime weights [65535, 65534] must split ~50/50, got {:?}",
        fwd_counts
    );

    // Reversed order: [65534, 65535, 0] -> near-50/50 split with heavier backend >= lighter.
    let rev = build_maglev_table(&ids, &[65534, 65535, 0]).expect("rev table");
    let mut rev_counts = [0usize; 3];
    for &slot in rev.iter() {
        rev_counts[slot as usize] += 1;
    }
    assert_eq!(rev_counts[2], 0, "drained backend must receive 0 slots");
    assert_eq!(rev_counts[0] + rev_counts[1], MAGLEV_M);
    assert!(
        rev_counts[0].abs_diff(rev_counts[1]) <= 2,
        "nearly equal large coprime weights [65534, 65535] must split ~50/50, got {:?}",
        rev_counts
    );
    assert!(rev_counts[1] >= rev_counts[0]);

    // Extreme ratio [65535, 1] and [1, 65535] stay proportional within 1 slot.
    let ids2 = [ids[0], ids[1]];
    for weights in [[65535u16, 1u16], [1u16, 65535u16]] {
        let t = build_maglev_table(&ids2, &weights).expect("extreme ratio table");
        let mut counts = [0usize; 2];
        for &slot in t.iter() {
            counts[slot as usize] += 1;
        }
        let heavy_idx = if weights[0] > weights[1] { 0 } else { 1 };
        let light_idx = 1 - heavy_idx;
        assert_eq!(counts[heavy_idx], MAGLEV_M - 1);
        assert_eq!(counts[light_idx], 1);
    }

    // Many small-weight backends alongside one max-weight backend ([65535, 1 x 100])
    // where sum(weights) > MAGLEV_M must NOT starve small-weight backends to 0 slots
    // (Webster / Sainte-Laguë vs D'Hondt).
    let mut mixed_ids = Vec::with_capacity(101);
    let mut mixed_weights = Vec::with_capacity(101);
    mixed_ids.push(maglev_id_v4(Ipv4Addr::new(10, 0, 4, 1)));
    mixed_weights.push(65535u16);
    for i in 1..=100u8 {
        mixed_ids.push(maglev_id_v4(Ipv4Addr::new(10, 0, 5, i)));
        mixed_weights.push(1u16);
    }
    let mixed_table = build_maglev_table(&mixed_ids, &mixed_weights).expect("mixed table");
    let mut mixed_counts = vec![0usize; 101];
    for &slot in mixed_table.iter() {
        mixed_counts[slot as usize] += 1;
    }
    for (idx, &cnt) in mixed_counts.iter().enumerate().skip(1) {
        assert_eq!(
            cnt, 1,
            "live weight=1 backend {idx} must receive 1 proportional slot, not be starved to 0"
        );
    }
    assert_eq!(mixed_counts[0], MAGLEV_M - 100);

    // Deterministic output across repeated builds.
    let fwd_again = build_maglev_table(&ids, &[65535, 65534, 0]).expect("fwd table 2");
    assert_eq!(&*fwd, &*fwd_again);
}

#[test]
fn maglev_table_cache_deduplicates_identical_lists() {
    let mut cache = MaglevTableCache::default();
    let ids = [
        maglev_id_v6("2001:db8::1".parse().unwrap()),
        maglev_id_v6("2001:db8::2".parse().unwrap()),
    ];
    let weights = [100u16, 100u16];

    let t1 = cache.get_or_build(&ids, &weights, MAGLEV_M).unwrap();
    let t2 = cache.get_or_build(&ids, &weights, MAGLEV_M).unwrap();
    assert_eq!(cache.builds(), 1, "identical list must reuse cached table");
    assert!(Arc::ptr_eq(&t1, &t2));

    cache.sweep();
    let t3 = cache.get_or_build(&ids, &weights, MAGLEV_M).unwrap();
    assert_eq!(
        cache.builds(),
        1,
        "entry used in previous epoch survives sweep"
    );
    assert!(Arc::ptr_eq(&t1, &t3));

    cache.sweep();
    cache.sweep(); // now unused across an entire epoch -> evicted
    let _t4 = cache.get_or_build(&ids, &weights, MAGLEV_M).unwrap();
    assert_eq!(cache.builds(), 2, "evicted entry rebuilds on next request");
}

#[test]
fn dsr_l2_rewrite_v4_and_v6_preserves_vip_and_updates_mac_ttl() {
    let client_v4 = Ipv4Addr::new(192, 0, 2, 10);
    let vip_v4 = Ipv4Addr::new(203, 0, 113, 10);
    let mut frame4 = build_v4_tcp_frame(client_v4, vip_v4, 41000, 443, 0x02, b"hello");
    let backend_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let router_mac = [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

    rewrite_dsr_l2(&mut frame4, 14, backend_mac, router_mac, false).expect("dsr-l2 v4");
    assert_eq!(&frame4[0..6], &backend_mac);
    assert_eq!(&frame4[6..12], &router_mac);
    // VIP destination IP untouched.
    assert_eq!(&frame4[30..34], &vip_v4.octets());
    // TTL decremented from 64 -> 63 and IPv4 header checksum valid.
    assert_eq!(frame4[14 + 8], 63);
    assert_eq!(
        u16::from_be_bytes([frame4[14 + 10], frame4[14 + 11]]),
        ipv4_header_checksum(&frame4[14..34])
    );

    let client_v6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let vip_v6: Ipv6Addr = "2001:db8:2::10".parse().unwrap();
    let mut frame6 = build_v6_tcp_frame(client_v6, vip_v6, 41000, 443, 0x02, b"hello6");
    rewrite_dsr_l2(&mut frame6, 14, backend_mac, router_mac, true).expect("dsr-l2 v6");
    assert_eq!(&frame6[0..6], &backend_mac);
    assert_eq!(&frame6[6..12], &router_mac);
    assert_eq!(&frame6[14 + 24..14 + 40], &vip_v6.octets());
    assert_eq!(frame6[14 + 7], 63);
}

#[test]
fn dsr_encap_v4_and_v6_headers_and_mtu_check() {
    let client_v4 = Ipv4Addr::new(192, 0, 2, 10);
    let vip_v4 = Ipv4Addr::new(203, 0, 113, 10);
    let encap_src_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let backend_v4 = Ipv4Addr::new(10, 0, 5, 11);
    let dst_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
    let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

    let frame4 = build_v4_tcp_frame(client_v4, vip_v4, 50000, 80, 0x02, b"payload");
    let encap4 = encap_dsr_ipip_v4(
        &frame4,
        14,
        encap_src_v4,
        backend_v4,
        dst_mac,
        src_mac,
        0,
        1500,
    )
    .expect("v4 ipip encap");
    assert_eq!(&encap4[0..6], &dst_mac);
    assert_eq!(&encap4[6..12], &src_mac);
    assert_eq!(u16::from_be_bytes([encap4[12], encap4[13]]), 0x0800);
    assert_eq!(encap4[14 + 9], 4, "outer protocol must be IP-in-IP (4)");
    assert_eq!(&encap4[14 + 12..14 + 16], &encap_src_v4.octets());
    assert_eq!(&encap4[14 + 16..14 + 20], &backend_v4.octets());
    assert_eq!(
        u16::from_be_bytes([encap4[14 + 10], encap4[14 + 11]]),
        ipv4_header_checksum(&encap4[14..34])
    );
    // Inner header starts at 34 with VIP preserved and TTL decremented 64 -> 63.
    assert_eq!(&encap4[34 + 16..34 + 20], &vip_v4.octets());
    assert_eq!(encap4[34 + 8], 63);
    assert_eq!(
        u16::from_be_bytes([encap4[34 + 10], encap4[34 + 11]]),
        ipv4_header_checksum(&encap4[34..54])
    );

    // MTU check triggers MtuExceeded.
    let err = encap_dsr_ipip_v4(
        &frame4,
        14,
        encap_src_v4,
        backend_v4,
        dst_mac,
        src_mac,
        0,
        60,
    )
    .expect_err("must reject oversize encap");
    assert!(matches!(err, LbPacketError::MtuExceeded { mtu: 60, .. }));

    // IPv6-in-IPv6 encap.
    let client_v6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let vip_v6: Ipv6Addr = "2001:db8:2::10".parse().unwrap();
    let encap_src_v6: Ipv6Addr = "2001:db8:fe::1".parse().unwrap();
    let backend_v6: Ipv6Addr = "2001:db8:be::11".parse().unwrap();
    let frame6 = build_v6_tcp_frame(client_v6, vip_v6, 50000, 80, 0x02, b"payload6");
    let encap6 = encap_dsr_ipip_v6(
        &frame6,
        14,
        encap_src_v6,
        backend_v6,
        dst_mac,
        src_mac,
        0,
        1500,
    )
    .expect("v6 ipip encap");
    assert_eq!(u16::from_be_bytes([encap6[12], encap6[13]]), 0x86dd);
    assert_eq!(
        encap6[14 + 6],
        41,
        "outer next header must be IPv6-in-IPv6 (41)"
    );
    assert_eq!(&encap6[14 + 8..14 + 24], &encap_src_v6.octets());
    assert_eq!(&encap6[14 + 24..14 + 40], &backend_v6.octets());
    // Inner IPv6 starts at 54 with VIP preserved and hop-limit decremented.
    assert_eq!(&encap6[54 + 24..54 + 40], &vip_v6.octets());
    assert_eq!(encap6[54 + 7], 63);
}

#[test]
fn stateful_dnat_v4_v6_packet_rewrite_reverse_and_stickiness_across_churn() {
    let engine = LbEngine::new();
    let vip_v4 = Ipv4Addr::new(203, 0, 113, 80);
    let snat_v4 = Ipv4Addr::new(10, 0, 99, 1);
    let be1 = Ipv4Addr::new(10, 0, 10, 1);
    let be2 = Ipv4Addr::new(10, 0, 10, 2);
    let be3 = Ipv4Addr::new(10, 0, 10, 3);

    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "web-dnat".into(),
            addr: IpAddr::V4(vip_v4),
            proto: PROTO_TCP,
            port: 80,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: Some(IpAddr::V4(snat_v4)),
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(be1),
                    weight: 100,
                    target_port: 8080,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be2),
                    weight: 100,
                    target_port: 8080,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    let mut flow_cache = WorkerLbFlowCache::default();
    let client_ip = Ipv4Addr::new(192, 0, 2, 55);
    let client_port = 51234u16;
    let t0 = 1_000_000_000u64;

    // 1. Client SYN -> VIP:80
    let dec1 = {
        let guard = engine.load_table();
        engine
            .select_forward_v4(
                guard.as_deref().unwrap(),
                &mut flow_cache,
                0,
                client_ip,
                vip_v4,
                client_port,
                80,
                PROTO_TCP,
                0x02, // SYN
                60,
                t0,
            )
            .expect("dnat selection")
    };
    let chosen_be = dec1.backend_ip;
    assert_eq!(dec1.target_port, 8080);
    assert_eq!(dec1.snat_source, Some(snat_v4));

    // Verify forward packet rewrite checksum accuracy.
    let mut fwd = build_v4_tcp_frame(client_ip, vip_v4, client_port, 80, 0x02, b"GET /");
    rewrite_dnat_v4(
        &mut fwd,
        14,
        dec1.snat_source,
        Some(chosen_be),
        None,
        Some(dec1.target_port),
        true,
    )
    .expect("rewrite fwd dnat v4");
    assert_eq!(&fwd[14 + 12..14 + 16], &snat_v4.octets());
    assert_eq!(&fwd[14 + 16..14 + 20], &chosen_be.octets());
    assert_eq!(u16::from_be_bytes([fwd[34 + 2], fwd[34 + 3]]), 8080);
    assert_eq!(
        u16::from_be_bytes([fwd[14 + 10], fwd[14 + 11]]),
        ipv4_header_checksum(&fwd[14..34])
    );
    let expected_tcp_csum = {
        let mut copy = fwd[34..].to_vec();
        copy[16] = 0;
        copy[17] = 0;
        full_l4_checksum_v4(snat_v4, chosen_be, PROTO_TCP, &copy)
    };
    assert_eq!(
        u16::from_be_bytes([fwd[34 + 16], fwd[34 + 17]]),
        expected_tcp_csum
    );

    // 2. Backend SYN-ACK -> snat_v4:client_port -> reverse un-DNAT + un-SNAT!
    let rev = engine
        .lookup_reverse_dnat_v4(
            0,
            chosen_be,
            snat_v4,
            8080,
            client_port,
            PROTO_TCP,
            0x12, // SYN-ACK
            t0 + 10_000_000,
        )
        .expect("reverse dnat match");
    assert_eq!(rev.vip_ip, vip_v4);
    assert_eq!(rev.vip_port, 80);
    assert_eq!(rev.orig_client_ip, Some(client_ip));

    let mut reply = build_v4_tcp_frame(chosen_be, snat_v4, 8080, client_port, 0x12, b"HTTP/1.1");
    rewrite_dnat_v4(
        &mut reply,
        14,
        Some(rev.vip_ip),
        rev.orig_client_ip,
        Some(rev.vip_port),
        None,
        true,
    )
    .expect("rewrite rev dnat v4");
    assert_eq!(&reply[14 + 12..14 + 16], &vip_v4.octets());
    assert_eq!(&reply[14 + 16..14 + 20], &client_ip.octets());
    assert_eq!(u16::from_be_bytes([reply[34], reply[34 + 1]]), 80);
    let expected_rev_csum = {
        let mut copy = reply[34..].to_vec();
        copy[16] = 0;
        copy[17] = 0;
        full_l4_checksum_v4(vip_v4, client_ip, PROTO_TCP, &copy)
    };
    assert_eq!(
        u16::from_be_bytes([reply[34 + 16], reply[34 + 17]]),
        expected_rev_csum
    );

    // 3. Client ACK establishes TCP connection (RFC 5382 7440s timeout).
    {
        let guard = engine.load_table();
        let _ = engine.select_forward_v4(
            guard.as_deref().unwrap(),
            &mut flow_cache,
            0,
            client_ip,
            vip_v4,
            client_port,
            80,
            PROTO_TCP,
            0x10, // ACK
            52,
            t0 + 20_000_000,
        );
    }

    // 4. Churn backend table: drain `chosen_be` to weight=0 and add `be3`!
    // In-flight TCP flow MUST stay pinned to `chosen_be`, and counters MUST survive!
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "web-dnat".into(),
            addr: IpAddr::V4(vip_v4),
            proto: PROTO_TCP,
            port: 80,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: Some(IpAddr::V4(snat_v4)),
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(be1),
                    weight: if chosen_be == be1 { 0 } else { 100 },
                    target_port: 8080,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be2),
                    weight: if chosen_be == be2 { 0 } else { 100 },
                    target_port: 8080,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be3),
                    weight: 300,
                    target_port: 8080,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    // Existing flow stays pinned to drained `chosen_be`!
    {
        let guard = engine.load_table();
        let dec_after = engine
            .select_forward_v4(
                guard.as_deref().unwrap(),
                &mut flow_cache,
                0,
                client_ip,
                vip_v4,
                client_port,
                80,
                PROTO_TCP,
                0x18, // PSH-ACK
                200,
                t0 + 30_000_000,
            )
            .expect("pinned flow survives drain");
        assert!(dec_after.from_cache);
        assert_eq!(dec_after.backend_ip, chosen_be);

        // Brand-new flows never select the drained backend.
        for p in 40000u16..40100 {
            let dec_new = engine
                .select_forward_v4(
                    guard.as_deref().unwrap(),
                    &mut flow_cache,
                    0,
                    Ipv4Addr::new(192, 0, 2, 99),
                    vip_v4,
                    p,
                    80,
                    PROTO_TCP,
                    0x02,
                    60,
                    t0 + 40_000_000,
                )
                .unwrap();
            assert_ne!(
                dec_new.backend_ip, chosen_be,
                "new flow must not land on drained backend"
            );
        }
    }

    // Counters for `chosen_be` were carried over across the rebuild (60 + 52 + 200 = 312 bytes, 3 pkts).
    let stats = engine.stats();
    let be_stat = stats.vips[0]
        .backends
        .iter()
        .find(|b| b.address == IpAddr::V4(chosen_be))
        .expect("chosen_be stat");
    assert_eq!(be_stat.packets, 3);
    assert_eq!(be_stat.bytes, 312);
    assert_eq!(be_stat.weight, 0);

    // RFC 5382 aging: established TCP survives 1 hour idle, non-established UDP expires after 120s.
    let one_hour = 3600 * 1_000_000_000u64;
    engine.dnat_store().sweep_now(t0 + one_hour);
    assert!(
        engine.dnat_store().active_count() >= 1,
        "established TCP session must survive 1h idle (RFC 5382)"
    );
    // Advance past 7440s -> established TCP expires.
    engine
        .dnat_store()
        .sweep_now(t0 + 30_000_000 + LB_DNAT_TCP_ESTABLISHED_IDLE_NS + 1);
    assert_eq!(engine.dnat_store().active_count(), 0);
}

#[test]
fn stateful_dnat_v6_checksum_and_udp_expiry() {
    let client_v6: Ipv6Addr = "2001:db8:1::22".parse().unwrap();
    let vip_v6: Ipv6Addr = "2001:db8:2::80".parse().unwrap();
    let be_v6: Ipv6Addr = "2001:db8:3::11".parse().unwrap();

    let mut frame = build_v6_tcp_frame(client_v6, vip_v6, 55000, 443, 0x02, b"tls-hello");
    rewrite_dnat_v6(&mut frame, 14, None, Some(be_v6), None, Some(8443), true)
        .expect("v6 dnat rewrite");
    assert_eq!(&frame[14 + 24..14 + 40], &be_v6.octets());
    assert_eq!(u16::from_be_bytes([frame[54 + 2], frame[54 + 3]]), 8443);
    assert_eq!(frame[14 + 7], 63);
    let expected = {
        let mut copy = frame[54..].to_vec();
        copy[16] = 0;
        copy[17] = 0;
        full_l4_checksum_v6(client_v6, be_v6, PROTO_TCP, &copy)
    };
    assert_eq!(
        u16::from_be_bytes([frame[54 + 16], frame[54 + 17]]),
        expected
    );

    // UDP entry ages out after LB_DNAT_IDLE_NS (120s).
    let engine = LbEngine::new();
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "dns-v6".into(),
            addr: IpAddr::V6(vip_v6),
            proto: PROTO_UDP,
            port: 53,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: None,
            redundancy_group: 0,
            backends: vec![LbBackendConfig {
                addr: IpAddr::V6(be_v6),
                weight: 100,
                target_port: 5353,
                mac: None,
                egress_ifindex: 0,
            }],
        }],
        table_size: MAGLEV_M,
    });
    let mut fc = WorkerLbFlowCache::default();
    let t0 = 5_000_000_000u64;
    {
        let guard = engine.load_table();
        let dec = engine
            .select_forward_v6(
                guard.as_deref().unwrap(),
                &mut fc,
                1,
                client_v6,
                vip_v6,
                60000,
                53,
                PROTO_UDP,
                0,
                80,
                t0,
            )
            .expect("v6 udp dnat");
        assert_eq!(dec.backend_ip, be_v6);
        assert_eq!(dec.target_port, 5353);
        let rev = engine
            .lookup_reverse_dnat_v6(
                0,
                be_v6,
                client_v6,
                5353,
                60000,
                PROTO_UDP,
                0,
                t0 + 1_000_000,
            )
            .expect("v6 udp reverse");
        assert_eq!(rev.vip_ip, vip_v6);
        assert_eq!(rev.vip_port, 53);
    }
    assert_eq!(engine.dnat_store().active_count(), 1);
    engine
        .dnat_store()
        .sweep_now(t0 + 1_000_000 + LB_DNAT_IDLE_NS + 1);
    assert_eq!(engine.dnat_store().active_count(), 0);
}

#[test]
fn hot_path_selection_zero_alloc_when_cache_warm() {
    let engine = LbEngine::new();
    let vip = Ipv4Addr::new(203, 0, 113, 20);
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "zero-alloc".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::DsrL2,
            encap_source: None,
            snat_source: None,
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    weight: 100,
                    target_port: 0,
                    mac: Some([0x02, 0, 0, 0, 0, 1]),
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    weight: 100,
                    target_port: 0,
                    mac: Some([0x02, 0, 0, 0, 0, 2]),
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    let mut fc = WorkerLbFlowCache::default();
    let client = Ipv4Addr::new(192, 0, 2, 10);
    // Warm the lazy per-worker cache once.
    {
        let guard = engine.load_table();
        let _ = engine.select_forward_v4(
            guard.as_deref().unwrap(),
            &mut fc,
            0,
            client,
            vip,
            12345,
            443,
            PROTO_TCP,
            0x10,
            128,
            1000,
        );
    }

    // Subsequent hot-path lookups MUST perform 0 heap allocations.
    let (dec, allocs) = crate::test_alloc::count_allocs(|| {
        let guard = engine.load_table();
        let table = guard.as_deref().unwrap();
        let mut last = None;
        for port in 12345u16..12445 {
            last = engine.select_forward_v4(
                table, &mut fc, 0, client, vip, port, 443, PROTO_TCP, 0x10, 128, 2000,
            );
        }
        last
    });
    assert!(dec.is_some());
    assert_eq!(
        allocs, 0,
        "LB hot-path selection must perform 0 heap allocations"
    );
}

#[test]
fn control_socket_sync_lb_and_lb_stats_round_trip() {
    use crate::protocol::{
        ControlRequest, ControlResponse, LbBackendWire, LbSyncRequest, LbVipWire,
    };
    use crate::server::{ServerState, SocketMode, handle_stream};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    let coordinator = crate::afxdp::Coordinator::new();
    let session_domain = coordinator.session_domain.clone();
    let state = Arc::new(Mutex::new(ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        snapshot_policy_mismatch_total: 0,
        quarantined_after_panic: false,
    }));
    let running = Arc::new(AtomicBool::new(true));

    let send_req = |req: ControlRequest| -> ControlResponse {
        let (mut client, server) = UnixStream::pair().expect("unix pair");
        let body = serde_json::to_vec(&req).expect("encode");
        client.write_all(&body).unwrap();
        client.write_all(b"\n").unwrap();
        client.flush().unwrap();
        handle_stream(
            server,
            "",
            state.clone(),
            running.clone(),
            session_domain.clone(),
            SocketMode::Main,
        )
        .expect("handle_stream");
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("decode response")
    };

    // 1. sync_lb pushes a VIP with 2 backends (one draining).
    let resp = send_req(ControlRequest {
        request_type: "sync_lb".to_string(),
        suppress_status: true,
        lb_sync: Some(LbSyncRequest {
            vips: vec![LbVipWire {
                name: "web-v4".to_string(),
                address: "203.0.113.10".to_string(),
                protocol: "tcp".to_string(),
                port: 443,
                mode: "dnat".to_string(),
                encap_source: String::new(),
                snat_source: "10.0.99.1".to_string(),
                redundancy_group: 0,
                backends: vec![
                    LbBackendWire {
                        address: "10.0.1.11".to_string(),
                        weight: 100,
                        target_port: 8443,
                        mac: String::new(),
                        egress_ifindex: 0,
                    },
                    LbBackendWire {
                        address: "10.0.1.12".to_string(),
                        weight: 0,
                        target_port: 8443,
                        mac: String::new(),
                        egress_ifindex: 0,
                    },
                ],
            }],
            table_size: 0,
        }),
        ..Default::default()
    });
    assert!(resp.ok, "sync_lb failed: {}", resp.error);

    // 2. lb_stats returns the synced VIP and backends.
    let stats_resp = send_req(ControlRequest {
        request_type: "lb_stats".to_string(),
        suppress_status: true,
        ..Default::default()
    });
    assert!(stats_resp.ok, "lb_stats failed: {}", stats_resp.error);
    let lb_stats = stats_resp.lb_stats.expect("lb_stats payload");
    assert_eq!(lb_stats.vips.len(), 1);
    assert_eq!(lb_stats.vips[0].name, "web-v4");
    assert_eq!(lb_stats.vips[0].backends.len(), 2);
    assert_eq!(lb_stats.vips[0].backends[0].target_port, 8443);
    assert_eq!(lb_stats.vips[0].backends[1].weight, 0);

    // 3. Invalid family mismatch is rejected cleanly.
    let bad_resp = send_req(ControlRequest {
        request_type: "sync_lb".to_string(),
        suppress_status: true,
        lb_sync: Some(LbSyncRequest {
            vips: vec![LbVipWire {
                name: "bad".to_string(),
                address: "203.0.113.10".to_string(),
                protocol: "tcp".to_string(),
                port: 80,
                mode: "dsr-l2".to_string(),
                backends: vec![LbBackendWire {
                    address: "2001:db8::1".to_string(),
                    weight: 100,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            table_size: 0,
        }),
        ..Default::default()
    });
    assert!(!bad_resp.ok);
    assert!(bad_resp.error.contains("family mismatch"));
}

#[test]
fn validation_rejects_composite_or_oversized_table_size_unknown_mode_and_duplicate_vip() {
    use crate::protocol::{LbBackendWire, LbSyncRequest, LbVipWire};

    assert!(!maglev::is_prime(0));
    assert!(!maglev::is_prime(1));
    assert!(maglev::is_prime(2));
    assert!(!maglev::is_prime(4));
    assert!(!maglev::is_prime(65536));
    assert!(maglev::is_prime(65537));
    assert!(maglev::build_maglev_table_with_size(&[1, 2], &[100, 100], 65536).is_none());
    assert!(maglev::build_maglev_table_with_size(&[1, 2], &[100, 100], 100_003).is_none());

    // Composite table_size rejected cleanly.
    let req_comp = LbSyncRequest {
        vips: vec![],
        table_size: 100,
    };
    assert!(req_comp.to_program().is_err());

    // Oversized table_size rejected cleanly.
    let req_big = LbSyncRequest {
        vips: vec![],
        table_size: 1_000_003,
    };
    assert!(req_big.to_program().is_err());

    // Unknown mode rejected cleanly (no silent fallback to DsrL2).
    assert!(LbMode::from_str_mode("bogus-mode").is_err());
    let req_mode = LbSyncRequest {
        vips: vec![LbVipWire {
            name: "v1".into(),
            address: "203.0.113.1".into(),
            protocol: "tcp".into(),
            port: 80,
            mode: "bogus".into(),
            ..Default::default()
        }],
        table_size: 0,
    };
    assert!(req_mode.to_program().is_err());

    // Duplicate (addr, proto, port) rejected cleanly.
    let req_dup = LbSyncRequest {
        vips: vec![
            LbVipWire {
                name: "v1".into(),
                address: "203.0.113.1".into(),
                protocol: "tcp".into(),
                port: 80,
                mode: "dnat".into(),
                backends: vec![LbBackendWire {
                    address: "10.0.0.1".into(),
                    weight: 100,
                    ..Default::default()
                }],
                ..Default::default()
            },
            LbVipWire {
                name: "v2".into(),
                address: "203.0.113.1".into(),
                protocol: "tcp".into(),
                port: 80,
                mode: "dsr-l2".into(),
                ..Default::default()
            },
        ],
        table_size: 0,
    };
    assert!(req_dup.to_program().is_err());
}

#[test]
fn dnat_snat_collision_allocates_pat_port_without_hijacking_client_a() {
    let engine = LbEngine::new();
    let vip = Ipv4Addr::new(198, 51, 100, 50);
    let snat = Ipv4Addr::new(10, 99, 0, 1);
    let be = Ipv4Addr::new(10, 0, 1, 10);
    let client_a = Ipv4Addr::new(192, 0, 2, 10);
    let client_b = Ipv4Addr::new(192, 0, 2, 20);
    let shared_ephemeral_port = 50000u16;

    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "snat-pat".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: Some(IpAddr::V4(snat)),
            redundancy_group: 1,
            backends: vec![LbBackendConfig {
                addr: IpAddr::V4(be),
                weight: 100,
                target_port: 8443,
                mac: None,
                egress_ifindex: 0,
            }],
        }],
        table_size: MAGLEV_M,
    });

    let mut fc = WorkerLbFlowCache::default();
    let t0 = 10_000_000_000u64;
    let guard = engine.load_table();
    let table = guard.as_deref().unwrap();

    // Client A connects with ephemeral port 50000 -> keeps original port.
    let dec_a = engine
        .select_forward_v4(
            table,
            &mut fc,
            0,
            client_a,
            vip,
            shared_ephemeral_port,
            443,
            PROTO_TCP,
            0x02,
            60,
            t0,
        )
        .expect("client A forward");
    assert_eq!(dec_a.translated_sport, None);

    // Client B connects with the EXACT SAME ephemeral port 50000 -> MUST NOT hijack Client A!
    let dec_b = engine
        .select_forward_v4(
            table,
            &mut fc,
            0,
            client_b,
            vip,
            shared_ephemeral_port,
            443,
            PROTO_TCP,
            0x02,
            60,
            t0 + 1_000_000,
        )
        .expect("client B forward");
    let pat_port_b = dec_b
        .translated_sport
        .expect("client B must receive a disambiguated PAT source port");
    assert_ne!(pat_port_b, shared_ephemeral_port);

    // Client B's follow-up ACK (even on a different worker with empty flow cache!) resolves the same PAT port.
    let mut fc_other_worker = WorkerLbFlowCache::default();
    let dec_b_ack = engine
        .select_forward_v4(
            table,
            &mut fc_other_worker,
            1,
            client_b,
            vip,
            shared_ephemeral_port,
            443,
            PROTO_TCP,
            0x10,
            52,
            t0 + 2_000_000,
        )
        .expect("client B ack");
    assert_eq!(dec_b_ack.translated_sport, Some(pat_port_b));

    // Reverse lookup for port 50000 still maps strictly to Client A.
    let rev_a = engine
        .lookup_reverse_dnat_v4(
            0,
            be,
            snat,
            8443,
            shared_ephemeral_port,
            PROTO_TCP,
            0x12,
            t0 + 3_000_000,
        )
        .expect("reverse A");
    assert_eq!(rev_a.orig_client_ip, Some(client_a));
    assert_eq!(rev_a.orig_client_port, None);
    assert_eq!(rev_a.redundancy_group, 1);

    // Reverse lookup for PAT port maps strictly to Client B and restores port 50000!
    let rev_b = engine
        .lookup_reverse_dnat_v4(
            0,
            be,
            snat,
            8443,
            pat_port_b,
            PROTO_TCP,
            0x12,
            t0 + 4_000_000,
        )
        .expect("reverse B");
    assert_eq!(rev_b.orig_client_ip, Some(client_b));
    assert_eq!(rev_b.orig_client_port, Some(shared_ephemeral_port));
    assert_eq!(rev_b.redundancy_group, 1);

    // Removing the backend from LbTable MUST NOT blackhole in-flight reverse DNAT replies!
    drop(guard);
    engine.update_program(LbProgram {
        vips: vec![],
        table_size: MAGLEV_M,
    });
    assert!(
        engine.has_vips(),
        "active DNAT reverse sessions keep has_vips gate open"
    );
    let rev_a_after_removal = engine
        .lookup_reverse_dnat_v4(
            0,
            be,
            snat,
            8443,
            shared_ephemeral_port,
            PROTO_TCP,
            0x10,
            t0 + 5_000_000,
        )
        .expect("reverse A survives backend removal until expiry");
    assert_eq!(rev_a_after_removal.orig_client_ip, Some(client_a));

    // Inline expiry check rejects expired entries even before sweep_one_shard visits the shard!
    let expired_t = t0 + 5_000_000 + LB_DNAT_IDLE_NS + 1;
    assert!(
        engine
            .lookup_reverse_dnat_v4(
                0,
                be,
                snat,
                8443,
                shared_ephemeral_port,
                PROTO_TCP,
                0x10,
                expired_t
            )
            .is_none(),
        "expired reverse DNAT entry must not match even before sweep"
    );

    // Incremental sweep_one_shard reaps across all 256 shards cleanly.
    for _ in 0..dnat::LB_DNAT_SHARDS {
        engine.housekeeping_tick(expired_t);
    }
    assert_eq!(engine.dnat_store().active_count(), 0);
    assert!(!engine.has_vips());
}

#[test]
fn dnat_snat_pat_port_stable_after_earlier_slot_expires() {
    let engine = LbEngine::new();
    let vip = Ipv4Addr::new(198, 51, 100, 51);
    let snat = Ipv4Addr::new(10, 99, 0, 2);
    let be = Ipv4Addr::new(10, 0, 1, 11);
    let client_a = Ipv4Addr::new(192, 0, 2, 11);
    let client_b = Ipv4Addr::new(192, 0, 2, 22);
    let shared_port = 51000u16;

    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "snat-pat-stability".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: Some(IpAddr::V4(snat)),
            redundancy_group: 1,
            backends: vec![LbBackendConfig {
                addr: IpAddr::V4(be),
                weight: 100,
                target_port: 8443,
                mac: None,
                egress_ifindex: 0,
            }],
        }],
        table_size: MAGLEV_M,
    });

    let mut fc = WorkerLbFlowCache::default();
    let t0 = 10_000_000_000u64;
    let guard = engine.load_table();
    let table = guard.as_deref().unwrap();

    // 1. Client A claims step 0 (untranslated source port 51000), stays New (120s timeout).
    let dec_a = engine
        .select_forward_v4(
            table,
            &mut fc,
            0,
            client_a,
            vip,
            shared_port,
            443,
            PROTO_TCP,
            0x02,
            60,
            t0,
        )
        .expect("client A SYN");
    assert_eq!(dec_a.translated_sport, None);

    // 2. Client B collides on port 51000 -> claims step 1 (PAT port P1) and establishes (7440s timeout).
    let dec_b = engine
        .select_forward_v4(
            table,
            &mut fc,
            0,
            client_b,
            vip,
            shared_port,
            443,
            PROTO_TCP,
            0x02,
            60,
            t0 + 1_000_000,
        )
        .expect("client B SYN");
    let p1 = dec_b
        .translated_sport
        .expect("client B must receive PAT port P1 at step 1");
    assert_ne!(p1, shared_port);
    // Complete handshake for Client B (reverse SYN-ACK -> Replied, forward ACK -> Established).
    let rev_b = engine
        .lookup_reverse_dnat_v4(0, be, snat, 8443, p1, PROTO_TCP, 0x12, t0 + 2_000_000)
        .expect("client B SYN-ACK");
    assert_eq!(rev_b.orig_client_ip, Some(client_b));
    let dec_b_est = engine
        .select_forward_v4(
            table,
            &mut fc,
            0,
            client_b,
            vip,
            shared_port,
            443,
            PROTO_TCP,
            0x10,
            52,
            t0 + 3_000_000,
        )
        .expect("client B ACK establish");
    assert_eq!(dec_b_est.translated_sport, Some(p1));

    // 3. Advance time past Client A's 120s New timeout (while Client B's 7440s Established entry is live)
    //    and sweep all shards so Client A's step-0 slot is completely removed.
    let t_after_a_expired = t0 + LB_DNAT_IDLE_NS + 10_000_000_000;
    for _ in 0..dnat::LB_DNAT_SHARDS {
        engine.housekeeping_tick(t_after_a_expired);
    }
    assert_eq!(engine.dnat_store().active_count(), 1);

    // 4. Client B sends a follow-up ACK: MUST still resolve its existing step-1 PAT port P1
    //    and MUST NOT reclaim step 0 (which would flip its source port mid-connection!).
    let dec_b_after = engine
        .select_forward_v4(
            table,
            &mut fc,
            0,
            client_b,
            vip,
            shared_port,
            443,
            PROTO_TCP,
            0x10,
            52,
            t_after_a_expired + 1_000_000,
        )
        .expect("client B follow-up ACK");
    assert_eq!(
        dec_b_after.translated_sport,
        Some(p1),
        "Client B must retain PAT port P1 after Client A at step 0 expires/is swept"
    );
    assert_eq!(
        engine.dnat_store().active_count(),
        1,
        "Client B ACK must refresh existing step-1 entry without inserting a duplicate at step 0"
    );
}

#[test]
fn flow_cache_bare_syn_rehash_fin_invalidation_ttl_and_vrf_isolation() {
    let engine = LbEngine::new();
    let vip = Ipv4Addr::new(198, 51, 100, 60);
    let be1 = Ipv4Addr::new(10, 0, 2, 1);
    let be2 = Ipv4Addr::new(10, 0, 2, 2);
    let client = Ipv4Addr::new(192, 0, 2, 55);

    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "drain-test".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 80,
            mode: LbMode::DsrL2,
            encap_source: None,
            snat_source: None,
            redundancy_group: 0,
            backends: vec![LbBackendConfig {
                addr: IpAddr::V4(be1),
                weight: 100,
                target_port: 0,
                mac: Some([0x02, 0, 0, 0, 0, 1]),
                egress_ifindex: 0,
            }],
        }],
        table_size: MAGLEV_M,
    });

    let mut fc = WorkerLbFlowCache::default();
    let t0 = 1_000_000_000u64;
    {
        let guard = engine.load_table();
        let table = guard.as_deref().unwrap();
        // VRF domain 1 MUST NOT match domain 0 VIP!
        assert!(
            engine
                .plan_forward_v4(table, &fc, 1, client, vip, 42000, 80, PROTO_TCP, 0x02, t0)
                .is_none(),
            "VRF domain 1 must not match domain 0 VIP"
        );
        let d1 = engine
            .select_forward_v4(
                table, &mut fc, 0, client, vip, 42000, 80, PROTO_TCP, 0x02, 60, t0,
            )
            .unwrap();
        assert_eq!(d1.backend_ip, be1);
    }

    // Drain be1 -> weight=0, add be2 -> weight=100.
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "drain-test".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 80,
            mode: LbMode::DsrL2,
            encap_source: None,
            snat_source: None,
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(be1),
                    weight: 0,
                    target_port: 0,
                    mac: Some([0x02, 0, 0, 0, 0, 1]),
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be2),
                    weight: 100,
                    target_port: 0,
                    mac: Some([0x02, 0, 0, 0, 0, 2]),
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    let guard = engine.load_table();
    let table = guard.as_deref().unwrap();
    // In-flight ACK stays pinned to draining be1.
    let d_ack = engine
        .select_forward_v4(
            table,
            &mut fc,
            0,
            client,
            vip,
            42000,
            80,
            PROTO_TCP,
            0x10,
            100,
            t0 + 1_000_000,
        )
        .unwrap();
    assert_eq!(d_ack.backend_ip, be1);
    assert!(d_ack.from_cache);

    // Brand-new bare SYN on the same 5-tuple MUST re-hash onto active be2!
    let d_syn = engine
        .plan_forward_v4(
            table,
            &fc,
            0,
            client,
            vip,
            42000,
            80,
            PROTO_TCP,
            0x02, // bare SYN
            t0 + 2_000_000,
        )
        .unwrap();
    assert_eq!(d_syn.backend_ip, be2);
    assert!(!d_syn.from_cache);

    // FIN preserves DSR affinity for half-close (#20034); RST invalidates immediately.
    let _ = engine.select_forward_v4(
        table,
        &mut fc,
        0,
        client,
        vip,
        42000,
        80,
        PROTO_TCP,
        0x11, // FIN-ACK
        52,
        t0 + 3_000_000,
    );
    let after_fin = engine
        .plan_forward_v4(
            table,
            &fc,
            0,
            client,
            vip,
            42000,
            80,
            PROTO_TCP,
            0x10,
            t0 + 4_000_000,
        )
        .unwrap();
    assert_eq!(after_fin.backend_ip, be1);
    assert!(after_fin.from_cache);

    let _ = engine.select_forward_v4(
        table,
        &mut fc,
        0,
        client,
        vip,
        42000,
        80,
        PROTO_TCP,
        0x14, // RST-ACK
        52,
        t0 + 5_000_000,
    );
    let after_rst = engine
        .plan_forward_v4(
            table,
            &fc,
            0,
            client,
            vip,
            42000,
            80,
            PROTO_TCP,
            0x10,
            t0 + 6_000_000,
        )
        .unwrap();
    assert_eq!(after_rst.backend_ip, be2);
    assert!(!after_rst.from_cache);

    // Established TCP affinity survives >120s idle and expires after 7440s (#20034).
    let _ = engine.select_forward_v4(
        table, &mut fc, 0, client, vip, 42001, 80, PROTO_TCP, 0x10, 60, t0,
    );
    let after_ttl = engine
        .plan_forward_v4(
            table,
            &fc,
            0,
            client,
            vip,
            42001,
            80,
            PROTO_TCP,
            0x10,
            t0 + flow_cache::LB_FLOW_CACHE_TCP_ESTABLISHED_IDLE_NS + 1,
        )
        .unwrap();
    assert!(!after_ttl.from_cache);
}

#[test]
fn packet_cross_vlan_ipv6_exthdr_udp_zero_csum_fragment_and_outer_id() {
    use packet::{
        LB_MAX_FRAME_SIZE, copy_frame_with_egress_l2_into, rewrite_dnat_v6_at, tcp_flags_at,
    };

    // 1. Cross-VLAN L2 header rewrite (untagged -> VLAN 100 -> VLAN 200 -> untagged).
    let client_v4 = Ipv4Addr::new(192, 0, 2, 5);
    let vip_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let untagged = build_v4_tcp_frame(client_v4, vip_v4, 44444, 80, 0x02, b"hello");
    let dmac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let smac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    let mut tagged100 = Vec::new();
    let (l3_100, l3_len) = copy_frame_with_egress_l2_into(
        &mut tagged100,
        &untagged,
        14,
        dmac,
        smac,
        100,
        false,
        LB_MAX_FRAME_SIZE,
    )
    .expect("untagged -> vlan 100");
    assert_eq!(l3_100, 18);
    assert_eq!(tagged100.len(), 18 + l3_len);
    assert_eq!(&tagged100[12..16], &[0x81, 0x00, 0x00, 100]);
    assert_eq!(&tagged100[16..18], &[0x08, 0x00]);

    let mut untagged_back = Vec::new();
    let (l3_0, _) = copy_frame_with_egress_l2_into(
        &mut untagged_back,
        &tagged100,
        18,
        dmac,
        smac,
        0,
        false,
        LB_MAX_FRAME_SIZE,
    )
    .expect("vlan 100 -> untagged");
    assert_eq!(l3_0, 14);
    assert_eq!(&untagged_back[12..14], &[0x08, 0x00]);

    // 2. IPv4 fragment rejected (MF=1 or frag_off > 0).
    let mut frag = untagged.clone();
    frag[14 + 6] = 0x20; // MF=1
    assert_eq!(
        copy_frame_with_egress_l2_into(
            &mut Vec::new(),
            &frag,
            14,
            dmac,
            smac,
            0,
            false,
            LB_MAX_FRAME_SIZE
        ),
        Err(LbPacketError::Fragmented)
    );

    // 3. DSR-Encap IPv4 assigns non-zero outer IPv4 ID when DF=0.
    let mut no_df = untagged.clone();
    no_df[14 + 6] = 0x00;
    let csum = ipv4_header_checksum(&no_df[14..34]);
    no_df[14 + 10..14 + 12].copy_from_slice(&csum.to_be_bytes());
    let encap = encap_dsr_ipip_v4(
        &no_df,
        14,
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        dmac,
        smac,
        0,
        1500,
    )
    .expect("encap no df");
    let outer_id = u16::from_be_bytes([encap[14 + 4], encap[14 + 5]]);
    assert_ne!(
        outer_id, 0,
        "outer IPv4 ID must be non-zero when inner DF=0"
    );

    // 4. tcp_flags_at refuses l4_off == 0 (never reads EtherType byte frame[13]).
    assert_eq!(tcp_flags_at(&untagged, 14, 0, PROTO_TCP), 0);
    assert_eq!(tcp_flags_at(&untagged, 14, 34, PROTO_TCP), 0x02);

    // 5. IPv6 extension header (Destination Options 8B) + UDP 0x0000 checksum preserved!
    let client_v6: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    let vip_v6: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
    let be_v6: Ipv6Addr = "2001:db8:3::1".parse().unwrap();
    let mut v6_ext = Vec::with_capacity(14 + 40 + 8 + 12);
    v6_ext.extend_from_slice(&[0u8; 12]);
    v6_ext.extend_from_slice(&0x86ddu16.to_be_bytes());
    let mut ip6 = [0u8; 40];
    ip6[0] = 0x60;
    ip6[4..6].copy_from_slice(&20u16.to_be_bytes()); // 8B ext + 12B UDP
    ip6[6] = 60; // Destination Options extension header
    ip6[7] = 64;
    ip6[8..24].copy_from_slice(&client_v6.octets());
    ip6[24..40].copy_from_slice(&vip_v6.octets());
    v6_ext.extend_from_slice(&ip6);
    // 8-byte Destination Options header -> next header = UDP (17), len = 0 (8 bytes).
    v6_ext.extend_from_slice(&[PROTO_UDP, 0, 1, 4, 0, 0, 0, 0]);
    // 12-byte UDP header + 4B payload with stored checksum 0x0000 (RFC 6935/6936).
    let udp_off = 14 + 40 + 8;
    v6_ext.extend_from_slice(&50000u16.to_be_bytes());
    v6_ext.extend_from_slice(&4789u16.to_be_bytes());
    v6_ext.extend_from_slice(&12u16.to_be_bytes());
    v6_ext.extend_from_slice(&0u16.to_be_bytes()); // stored UDP checksum 0x0000
    v6_ext.extend_from_slice(b"data");

    rewrite_dnat_v6_at(
        &mut v6_ext,
        14,
        udp_off,
        PROTO_UDP,
        None,
        Some(be_v6),
        None,
        Some(4790),
        true,
    )
    .expect("v6 exthdr udp dnat");
    assert_eq!(&v6_ext[14 + 24..14 + 40], &be_v6.octets());
    assert_eq!(
        u16::from_be_bytes([v6_ext[udp_off + 2], v6_ext[udp_off + 3]]),
        4790
    );
    assert_eq!(
        u16::from_be_bytes([v6_ext[udp_off + 6], v6_ext[udp_off + 7]]),
        0,
        "IPv6 UDP stored 0x0000 checksum must be preserved (RFC 6935/6936)"
    );
}

#[test]
fn graceful_drain_preserves_established_tcp_affinity_after_idle_19724() {
    let engine = LbEngine::new();
    let vip_v4 = Ipv4Addr::new(203, 0, 113, 74);
    let snat_v4 = Ipv4Addr::new(10, 99, 0, 74);
    let be1 = Ipv4Addr::new(10, 0, 74, 1);
    let be2 = Ipv4Addr::new(10, 0, 74, 2);
    let client_v4 = Ipv4Addr::new(192, 0, 2, 74);
    let sport = 52400u16;

    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "drain-idle-v4".into(),
            addr: IpAddr::V4(vip_v4),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: Some(IpAddr::V4(snat_v4)),
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(be1),
                    weight: 100,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be2),
                    weight: 100,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    let mut fc = WorkerLbFlowCache::default();
    let t0 = 10_000_000_000u64;

    // 1. Complete 3-way TCP handshake to establish connection (RFC 5382 7440s idle).
    let chosen_be = {
        let guard = engine.load_table();
        let table = guard.as_deref().unwrap();
        let syn = engine
            .select_forward_v4(
                table, &mut fc, 0, client_v4, vip_v4, sport, 443, PROTO_TCP, 0x02, 60, t0,
            )
            .expect("initial SYN");
        let chosen = syn.backend_ip;
        let rev = engine
            .lookup_reverse_dnat_v4(
                0,
                chosen,
                snat_v4,
                8443,
                sport,
                PROTO_TCP,
                0x12,
                t0 + 1_000_000,
            )
            .expect("SYN-ACK reverse");
        assert_eq!(rev.orig_client_ip, Some(client_v4));
        let ack = engine
            .select_forward_v4(
                table,
                &mut fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x10,
                52,
                t0 + 2_000_000,
            )
            .expect("handshake ACK");
        assert_eq!(ack.backend_ip, chosen);
        chosen
    };
    let active_be = if chosen_be == be1 { be2 } else { be1 };

    // 2. Gracefully drain `chosen_be` (weight=0) while `active_be` stays active.
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "drain-idle-v4".into(),
            addr: IpAddr::V4(vip_v4),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: Some(IpAddr::V4(snat_v4)),
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(chosen_be),
                    weight: 0,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(active_be),
                    weight: 100,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    // 3. Idle 121 seconds (> 120s LB_FLOW_CACHE_IDLE_NS, < 7440s established TTL).
    let t_after_121s = t0 + 2_000_000 + flow_cache::LB_FLOW_CACHE_IDLE_NS + 1_000_000_000;
    {
        let guard = engine.load_table();
        let table = guard.as_deref().unwrap();

        // Resumed PSH-ACK must stay pinned to drained `chosen_be` with 0 heap allocations.
        let (resumed, allocs) = crate::test_alloc::count_allocs(|| {
            engine.select_forward_v4(
                table,
                &mut fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x18, // PSH-ACK
                128,
                t_after_121s,
            )
        });
        let resumed = resumed.expect("resumed established flow after 121s idle");
        assert_eq!(
            resumed.backend_ip, chosen_be,
            "established TCP flow idle 121s must remain pinned to drained backend"
        );
        assert!(resumed.from_cache);
        assert_eq!(
            allocs, 0,
            "resumed established forward lookup+commit must perform 0 heap allocations"
        );
        assert_eq!(
            engine.dnat_store().active_count(),
            1,
            "resuming established flow must not allocate a duplicate DNAT entry on active backend"
        );

        // Cold worker cache (RSS shift) also stays pinned to drained `chosen_be`.
        let cold_fc = WorkerLbFlowCache::default();
        let cross_worker = engine
            .plan_forward_v4(
                table,
                &cold_fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x10,
                t_after_121s + 1_000_000,
            )
            .expect("cross-worker established flow");
        assert_eq!(cross_worker.backend_ip, chosen_be);
        assert!(cross_worker.from_cache);

        // Fresh bare SYN on the same 5-tuple MUST reselect active backend (honoring drain).
        let fresh_syn = engine
            .plan_forward_v4(
                table,
                &fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x02, // bare SYN
                t_after_121s + 2_000_000,
            )
            .expect("fresh SYN");
        assert_eq!(
            fresh_syn.backend_ip, active_be,
            "fresh bare SYN must select active backend, not drained backend"
        );
        assert!(!fresh_syn.from_cache);

        // Forward FIN-ACK delivers to `chosen_be` and keeps Closing affinity (120s)
        // so 4-way graceful close and half-closed (SHUT_WR) streams finish cleanly on `chosen_be`.
        let fin = engine
            .select_forward_v4(
                table,
                &mut fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x11, // FIN-ACK
                52,
                t_after_121s + 3_000_000,
            )
            .expect("FIN-ACK");
        assert_eq!(fin.backend_ip, chosen_be);

        // Post-client-FIN ACK (both warm cache and cold worker cache) MUST stay on `chosen_be`.
        let after_client_fin = engine
            .plan_forward_v4(
                table,
                &cold_fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x10, // final ACK
                t_after_121s + 4_000_000,
            )
            .expect("post-client-FIN ACK");
        assert_eq!(
            after_client_fin.backend_ip, chosen_be,
            "post-FIN ACK must stay pinned to chosen_be for 4-way TCP graceful close"
        );
        assert!(after_client_fin.from_cache);

        // Server-initiated FIN (reverse path) ALSO keeps Closing affinity for client's final ACK.
        let _ = engine
            .lookup_reverse_dnat_v4(
                0,
                chosen_be,
                snat_v4,
                8443,
                sport,
                PROTO_TCP,
                0x11, // server FIN-ACK
                t_after_121s + 5_000_000,
            )
            .expect("server FIN-ACK reverse");
        let after_server_fin = engine
            .plan_forward_v4(
                table,
                &cold_fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x10, // client ACK of server FIN
                t_after_121s + 6_000_000,
            )
            .expect("post-server-FIN ACK");
        assert_eq!(
            after_server_fin.backend_ip, chosen_be,
            "server-initiated FIN must preserve forward affinity for client's closing ACK"
        );

        // Post-FIN bare SYN on recycled 5-tuple MUST bypass Closing affinity and select `active_be`.
        let post_fin_syn = engine
            .plan_forward_v4(
                table,
                &fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x02, // bare SYN
                t_after_121s + 7_000_000,
            )
            .expect("post-FIN bare SYN");
        assert_eq!(post_fin_syn.backend_ip, active_be);
        assert!(!post_fin_syn.from_cache);

        // TCP RST delivers to `chosen_be` and IMMEDIATELY invalidates forward affinity.
        let rst = engine
            .select_forward_v4(
                table,
                &mut fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x04, // RST
                40,
                t_after_121s + 8_000_000,
            )
            .expect("RST");
        assert_eq!(rst.backend_ip, chosen_be);

        let after_rst = engine
            .plan_forward_v4(
                table,
                &fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x10, // ACK after RST invalidation
                t_after_121s + 9_000_000,
            )
            .expect("post-RST reselect");
        assert_eq!(
            after_rst.backend_ip, active_be,
            "RST must immediately invalidate forward affinity"
        );
        assert!(!after_rst.from_cache);

        // Warm active_be's reverse shard once via a fresh bare SYN, then assert:
        // (a) a subsequent expired-slot overwrite in that shard performs 0 heap allocs, and
        // (b) a subsequent new-flow insert in the same warmed shard performs 0 heap allocs.
        let t_warm = t_after_121s + 10_000_000;
        let warmed = engine
            .select_forward_v4(
                table, &mut fc, 0, client_v4, vip_v4, sport, 443, PROTO_TCP, 0x02, 60, t_warm,
            )
            .expect("warm active_be shard");
        assert_eq!(warmed.backend_ip, active_be);

        // Find a distinct client port whose reverse key hashes to the exact same warmed shard.
        let warmed_shard = DnatReverseKeyV4 {
            routing_domain: 0,
            proto: PROTO_TCP,
            backend_ip: u32::from(active_be),
            client_ip: u32::from(snat_v4),
            backend_port: 8443,
            client_port: sport,
        }
        .shard_idx();
        let sport_same_shard = ((sport + 1)..=65000)
            .find(|&p| {
                DnatReverseKeyV4 {
                    routing_domain: 0,
                    proto: PROTO_TCP,
                    backend_ip: u32::from(active_be),
                    client_ip: u32::from(snat_v4),
                    backend_port: 8443,
                    client_port: p,
                }
                .shard_idx()
                    == warmed_shard
            })
            .expect("peer port in same reverse shard");

        let (new_flow_rec, new_flow_allocs) = crate::test_alloc::count_allocs(|| {
            engine.select_forward_v4(
                table,
                &mut fc,
                0,
                client_v4,
                vip_v4,
                sport_same_shard,
                443,
                PROTO_TCP,
                0x02,
                60,
                t_warm + 1_000_000,
            )
        });
        assert_eq!(new_flow_rec.expect("new flow insert").backend_ip, active_be);
        assert_eq!(
            new_flow_allocs, 0,
            "post-warmup new-flow insertion must perform 0 heap allocations"
        );

        let t_expired_overwrite = t_warm + LB_DNAT_IDLE_NS + 1_000_000_000;
        let (reclaimed, reclaim_allocs) = crate::test_alloc::count_allocs(|| {
            engine.select_forward_v4(
                table,
                &mut fc,
                0,
                client_v4,
                vip_v4,
                sport,
                443,
                PROTO_TCP,
                0x02,
                60,
                t_expired_overwrite,
            )
        });
        assert_eq!(reclaimed.expect("reclaimed slot").backend_ip, active_be);
        assert_eq!(
            reclaim_allocs, 0,
            "expired-slot overwrite must perform 0 heap allocations"
        );

        let ((), sweep_allocs) = crate::test_alloc::count_allocs(|| {
            for _ in 0..8 {
                engine.housekeeping_tick(t_expired_overwrite + 1_000_000);
            }
        });
        assert_eq!(
            sweep_allocs, 0,
            "housekeeping_tick (reverse shard + forward bucket sweep) must perform 0 heap allocs"
        );
    }

    // 4. Symmetric IPv6 check: established TCP stays pinned after 121s idle on drained backend.
    let vip_v6: Ipv6Addr = "2001:db8:74::443".parse().unwrap();
    let be1_v6: Ipv6Addr = "2001:db8:be::1".parse().unwrap();
    let be2_v6: Ipv6Addr = "2001:db8:be::2".parse().unwrap();
    let client_v6: Ipv6Addr = "2001:db8:c::74".parse().unwrap();

    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "drain-idle-v6".into(),
            addr: IpAddr::V6(vip_v6),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: None,
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V6(be1_v6),
                    weight: 100,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V6(be2_v6),
                    weight: 100,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    let chosen_v6 = {
        let guard = engine.load_table();
        let table = guard.as_deref().unwrap();
        let syn = engine
            .select_forward_v6(
                table, &mut fc, 0, client_v6, vip_v6, sport, 443, PROTO_TCP, 0x02, 80, t0,
            )
            .expect("v6 SYN");
        let chosen = syn.backend_ip;
        let _ = engine
            .lookup_reverse_dnat_v6(
                0,
                chosen,
                client_v6,
                8443,
                sport,
                PROTO_TCP,
                0x12,
                t0 + 1_000_000,
            )
            .expect("v6 SYN-ACK");
        let _ = engine
            .select_forward_v6(
                table,
                &mut fc,
                0,
                client_v6,
                vip_v6,
                sport,
                443,
                PROTO_TCP,
                0x10,
                72,
                t0 + 2_000_000,
            )
            .expect("v6 ACK");
        chosen
    };
    let active_v6 = if chosen_v6 == be1_v6 { be2_v6 } else { be1_v6 };

    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "drain-idle-v6".into(),
            addr: IpAddr::V6(vip_v6),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: None,
            redundancy_group: 0,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V6(chosen_v6),
                    weight: 0,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V6(active_v6),
                    weight: 100,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    {
        let guard = engine.load_table();
        let table = guard.as_deref().unwrap();
        let (resumed_v6, v6_allocs) = crate::test_alloc::count_allocs(|| {
            engine.select_forward_v6(
                table,
                &mut fc,
                0,
                client_v6,
                vip_v6,
                sport,
                443,
                PROTO_TCP,
                0x18,
                128,
                t_after_121s,
            )
        });
        let resumed_v6 = resumed_v6.expect("v6 resumed after 121s idle");
        assert_eq!(resumed_v6.backend_ip, chosen_v6);
        assert!(resumed_v6.from_cache);
        assert_eq!(
            v6_allocs, 0,
            "IPv6 resumed established forward lookup+commit must perform 0 heap allocations"
        );

        let syn_v6 = engine
            .plan_forward_v6(
                table,
                &fc,
                0,
                client_v6,
                vip_v6,
                sport,
                443,
                PROTO_TCP,
                0x02,
                t_after_121s + 1_000_000,
            )
            .expect("v6 fresh SYN");
        assert_eq!(syn_v6.backend_ip, active_v6);
        assert!(!syn_v6.from_cache);
    }

    // 5. IPv6 bucket hash folds full /64 prefix (not just low 32 bits).
    let k6_a = DnatForwardKeyV6 {
        routing_domain: 0,
        proto: PROTO_TCP,
        client_ip: "2001:db8:aaaa::1".parse::<Ipv6Addr>().unwrap().octets(),
        vip_ip: vip_v6.octets(),
        client_port: 44444,
        vip_port: 443,
    };
    let k6_b = DnatForwardKeyV6 {
        client_ip: "2001:db8:bbbb::1".parse::<Ipv6Addr>().unwrap().octets(),
        ..k6_a
    };
    assert_ne!(
        k6_a.bucket_idx(),
        k6_b.bucket_idx(),
        "IPv6 forward bucket hash must fold upper prefix words"
    );

    // 6. Capacity-reap zero-alloc invariant on a full shard of expired entries.
    {
        let cap_store = LbDnatStore::new();
        let vip_cap = Ipv4Addr::new(203, 0, 113, 200);
        let be_cap = Ipv4Addr::new(10, 0, 200, 1);
        let mut target_shard = None;
        let mut inserted = 0usize;
        let mut port_idx = 0u32;
        while inserted < dnat::LB_DNAT_MAX_PER_SHARD {
            let cip = Ipv4Addr::new(
                192,
                0,
                ((port_idx >> 16) & 0xff) as u8,
                ((port_idx >> 8) & 0xff) as u8,
            );
            let sport_c = 1024 + (port_idx as u16 % 60000);
            let rkey = DnatReverseKeyV4 {
                routing_domain: 0,
                proto: PROTO_UDP,
                backend_ip: u32::from(be_cap),
                client_ip: u32::from(cip),
                backend_port: 53,
                client_port: sport_c,
            };
            let sidx = rkey.shard_idx();
            let want = *target_shard.get_or_insert(sidx);
            if sidx == want {
                let rec = cap_store.record_forward_v4(rkey, vip_cap, 0, None, 0, 0, t0);
                assert!(rec.is_some());
                inserted += 1;
            }
            port_idx += 1;
        }
        // Find one more key landing in the exact same full shard and insert after expiry:
        // triggers capacity reap inside record_forward_v4 with 0 heap allocations.
        let want = target_shard.unwrap();
        let next_key = loop {
            let cip = Ipv4Addr::new(
                198,
                51,
                ((port_idx >> 8) & 0xff) as u8,
                (port_idx & 0xff) as u8,
            );
            let sport_c = 1024 + (port_idx as u16 % 60000);
            let rkey = DnatReverseKeyV4 {
                routing_domain: 0,
                proto: PROTO_UDP,
                backend_ip: u32::from(be_cap),
                client_ip: u32::from(cip),
                backend_port: 53,
                client_port: sport_c,
            };
            port_idx += 1;
            if rkey.shard_idx() == want {
                break rkey;
            }
        };
        let t_reap = t0 + LB_DNAT_IDLE_NS + 1_000_000_000;
        let (reap_rec, cap_reap_allocs) = crate::test_alloc::count_allocs(|| {
            cap_store.record_forward_v4(next_key, vip_cap, 0, None, 0, 0, t_reap)
        });
        assert!(reap_rec.is_some());
        assert_eq!(
            cap_reap_allocs, 0,
            "capacity reap inside record_forward_v4 must perform 0 heap allocations"
        );
    }

    // 7. After sweep past established TTL and VIP removal, has_vips() returns false
    //    and both forward tables have 0 leaked entries.
    engine.update_program(LbProgram {
        vips: vec![],
        table_size: MAGLEV_M,
    });
    engine
        .dnat_store()
        .sweep_now(t_after_121s + LB_DNAT_TCP_ESTABLISHED_IDLE_NS + 10_000_000_000);
    assert_eq!(engine.dnat_store().active_count(), 0);
    assert_eq!(engine.dnat_store().fwd_live_count_v4(), 0);
    assert_eq!(engine.dnat_store().fwd_live_count_v6(), 0);
    assert!(!engine.has_vips());
}

#[test]
fn cache_line_alignment_and_isolation_invariants() {
    assert_eq!(std::mem::align_of::<CounterSlot>(), 64);
    assert_eq!(std::mem::align_of::<dnat::DnatShardV4>(), 64);
    assert_eq!(std::mem::align_of::<dnat::DnatShardV6>(), 64);
    assert_eq!(std::mem::align_of::<dnat::DnatFwdBucketV4>(), 64);
    assert_eq!(std::mem::align_of::<dnat::DnatFwdBucketV6>(), 64);
    assert_eq!(std::mem::align_of::<LbEngine>(), 64);
    assert!(
        std::mem::offset_of!(LbEngine, update_state) >= 64,
        "control-plane update_state mutex must sit on a separate cache line from hot fields"
    );
}
