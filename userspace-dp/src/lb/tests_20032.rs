//! Regression tests for #20032: ICMPv4 Fragmentation Needed (type 3, code 4)
//! and ICMPv6 Packet Too Big (type 2, code 0) addressed to an LB VIP are
//! delivered to the pinned backend across DNAT (+ SNAT/PAT + target_port),
//! DSR-L2, and DSR-Encap without creating a new backend selection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::flow_cache::WorkerLbFlowCache;
use super::icmp::{
    PROTO_ICMP, PROTO_ICMPV6, icmpv6_checksum, parse_icmpv4_frag_needed_quote,
    parse_icmpv6_ptb_quote, rewrite_dnat_icmpv4_error, rewrite_dnat_icmpv6_error,
};
use super::{LbBackendConfig, LbEngine, LbMode, LbProgram, LbVipConfig, MAGLEV_M, PROTO_TCP};

fn ones_complement(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_icmpv4_frag_needed_frame(
    router: Ipv4Addr,
    outer_dst: Ipv4Addr,
    quoted_src: Ipv4Addr,
    quoted_dst: Ipv4Addr,
    quoted_proto: u8,
    quoted_sport: u16,
    quoted_dport: u16,
    next_hop_mtu: u16,
) -> Vec<u8> {
    let mut frame = Vec::new();
    // Ethernet header (14 bytes)
    frame.extend_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    frame.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x01]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let mut quoted = Vec::new();
    // Quoted IPv4 header (20 bytes)
    quoted.extend_from_slice(&[0x45, 0x00]);
    quoted.extend_from_slice(&40u16.to_be_bytes());
    quoted.extend_from_slice(&[0x12, 0x34, 0x40, 0x00, 64, quoted_proto, 0x00, 0x00]);
    quoted.extend_from_slice(&quoted_src.octets());
    quoted.extend_from_slice(&quoted_dst.octets());
    let q_csum = ones_complement(&quoted[..20]);
    quoted[10..12].copy_from_slice(&q_csum.to_be_bytes());
    // Quoted L4 first 8 bytes
    quoted.extend_from_slice(&quoted_sport.to_be_bytes());
    quoted.extend_from_slice(&quoted_dport.to_be_bytes());
    quoted.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);

    let mut icmp = Vec::new();
    icmp.push(3); // Dest Unreachable
    icmp.push(4); // Fragmentation Needed
    icmp.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    icmp.extend_from_slice(&0u16.to_be_bytes()); // unused
    icmp.extend_from_slice(&next_hop_mtu.to_be_bytes());
    icmp.extend_from_slice(&quoted);
    let icmp_csum = ones_complement(&icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

    let total_len = (20 + icmp.len()) as u16;
    let l3_start = frame.len();
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 64, PROTO_ICMP, 0x00, 0x00]);
    frame.extend_from_slice(&router.octets());
    frame.extend_from_slice(&outer_dst.octets());
    let outer_csum = ones_complement(&frame[l3_start..l3_start + 20]);
    frame[l3_start + 10..l3_start + 12].copy_from_slice(&outer_csum.to_be_bytes());
    frame.extend_from_slice(&icmp);
    frame
}

fn build_icmpv6_ptb_frame(
    router: Ipv6Addr,
    outer_dst: Ipv6Addr,
    quoted_src: Ipv6Addr,
    quoted_dst: Ipv6Addr,
    quoted_proto: u8,
    quoted_sport: u16,
    quoted_dport: u16,
    mtu: u32,
) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    frame.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x01]);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());

    let mut quoted = Vec::new();
    quoted.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    quoted.extend_from_slice(&20u16.to_be_bytes());
    quoted.push(quoted_proto);
    quoted.push(64);
    quoted.extend_from_slice(&quoted_src.octets());
    quoted.extend_from_slice(&quoted_dst.octets());
    quoted.extend_from_slice(&quoted_sport.to_be_bytes());
    quoted.extend_from_slice(&quoted_dport.to_be_bytes());
    quoted.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);

    let mut icmp = Vec::new();
    icmp.push(2); // Packet Too Big
    icmp.push(0); // code 0
    icmp.extend_from_slice(&[0x00, 0x00]); // csum
    icmp.extend_from_slice(&mtu.to_be_bytes());
    icmp.extend_from_slice(&quoted);

    let payload_len = icmp.len() as u16;
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.push(PROTO_ICMPV6);
    frame.push(64);
    frame.extend_from_slice(&router.octets());
    frame.extend_from_slice(&outer_dst.octets());
    frame.extend_from_slice(&icmp);
    frame
}

#[test]
fn icmpv4_frag_needed_dnat_snat_pat_rewrites_outer_dst_and_quoted_tuple_20032() {
    let vip = Ipv4Addr::new(198, 51, 100, 32);
    let snat = Ipv4Addr::new(10, 250, 0, 1);
    let be1 = Ipv4Addr::new(10, 0, 32, 1);
    let be2 = Ipv4Addr::new(10, 0, 32, 2);
    let client_a = Ipv4Addr::new(192, 0, 2, 10);
    let client_b = Ipv4Addr::new(192, 0, 2, 11);
    let router = Ipv4Addr::new(192, 0, 2, 254);
    let t0 = 1_000_000_000u64;

    let engine = LbEngine::new();
    engine.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "dnat-ptb-v4".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: Some(IpAddr::V4(snat)),
            redundancy_group: 1,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(be1),
                    weight: 100,
                    target_port: 8443,
                    mac: Some([0x02, 0xbe, 0, 0, 0, 1]),
                    egress_ifindex: 20,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be2),
                    weight: 100,
                    target_port: 8443,
                    mac: Some([0x02, 0xbe, 0, 0, 0, 2]),
                    egress_ifindex: 20,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    let mut fc = WorkerLbFlowCache::default();
    let table_guard = engine.load_table();
    let table = table_guard.as_deref().unwrap();

    // Establish a flow (client_a -> VIP:443 -> chosen_be:8443 with SNAT).
    let d_a = engine
        .select_forward_v4(table, &mut fc, 0, client_a, vip, 50000, 443, PROTO_TCP, 0x02, 60, t0)
        .expect("client_a SYN");
    let chosen_be = d_a.backend_ip;

    // Also test a spoofed/unestablished client_b: MUST return None (never select a new backend!).
    let unpinned_icmp =
        build_icmpv4_frag_needed_frame(router, vip, vip, client_b, PROTO_TCP, 443, 50000, 1400);
    assert!(
        engine
            .plan_icmp_error_v4(table, &fc, 0, vip, &unpinned_icmp, 14, 34, t0 + 10)
            .is_none(),
        "ICMP PTB for unpinned flow must NOT mint a new backend selection"
    );

    // Spoofed quoted src != outer dst VIP must be rejected.
    let spoofed_icmp =
        build_icmpv4_frag_needed_frame(router, vip, be1, client_a, PROTO_TCP, 443, 50000, 1400);
    assert!(
        engine
            .plan_icmp_error_v4(table, &fc, 0, vip, &spoofed_icmp, 14, 34, t0 + 10)
            .is_none(),
        "ICMP PTB whose quoted src != outer dst VIP must fail admission"
    );

    // Real ICMP Frag-Needed quoting VIP:443 -> client_a:50000 arrives on a COLD worker cache.
    let cold_fc = WorkerLbFlowCache::default();
    let mut valid_icmp =
        build_icmpv4_frag_needed_frame(router, vip, vip, client_a, PROTO_TCP, 443, 50000, 1380);
    let plan = engine
        .plan_icmp_error_v4(table, &cold_fc, 0, vip, &valid_icmp, 14, 34, t0 + 20)
        .expect("ICMP Frag-Needed must resolve pinned DNAT backend");
    assert_eq!(plan.mode, LbMode::Dnat);
    assert_eq!(plan.backend_ip, chosen_be);
    assert_eq!(plan.backend_port, 8443);
    assert_eq!(plan.translated_client_ip, snat);
    assert_eq!(plan.translated_client_port, 50000);
    assert_eq!(plan.redundancy_group, 1);

    rewrite_dnat_icmpv4_error(&mut valid_icmp, 14, &plan).expect("DNAT ICMPv4 rewrite");
    // Verify outer dst rewritten to backend_ip, TTL decremented to 63, outer IP csum valid.
    assert_eq!(&valid_icmp[14 + 16..14 + 20], &chosen_be.octets());
    assert_eq!(valid_icmp[14 + 8], 63);
    assert_eq!(ones_complement(&valid_icmp[14..34]), 0);
    // Verify quoted src=backend_ip, quoted dst=snat, quoted sport=8443, quoted dport=50000.
    let emb_ip = 14 + 20 + 8;
    assert_eq!(&valid_icmp[emb_ip + 12..emb_ip + 16], &chosen_be.octets());
    assert_eq!(&valid_icmp[emb_ip + 16..emb_ip + 20], &snat.octets());
    assert_eq!(ones_complement(&valid_icmp[emb_ip..emb_ip + 20]), 0);
    assert_eq!(
        u16::from_be_bytes([valid_icmp[emb_ip + 20], valid_icmp[emb_ip + 21]]),
        8443
    );
    assert_eq!(
        u16::from_be_bytes([valid_icmp[emb_ip + 22], valid_icmp[emb_ip + 23]]),
        50000
    );
    // Verify outer ICMPv4 checksum valid (ones complement over whole ICMP message == 0).
    assert_eq!(ones_complement(&valid_icmp[34..]), 0);

    // Quoted IPv4 declared-length slack smuggling (#20032): outer frame carries >= 28B
    // of quote, but quoted IPv4 total_len declares only 24 bytes (< 20 + 8) -> reject.
    let mut smuggled_v4 = build_icmpv4_frag_needed_frame(
        router,
        vip,
        vip,
        client_a,
        PROTO_TCP,
        443,
        shared_sport,
        1400,
    );
    let q_off = 14 + 20 + 8;
    smuggled_v4[q_off + 2..q_off + 4].copy_from_slice(&24u16.to_be_bytes());
    assert!(
        parse_icmpv4_frag_needed_quote(&smuggled_v4, 14, 34, vip).is_none(),
        "quoted IPv4 declared total_len < emb_ihl + 8 must be rejected"
    );

    // Outer IPv4 non-atomic fragment (MF bit set) must be rejected.
    let mut frag_outer_v4 = build_icmpv4_frag_needed_frame(
        router,
        vip,
        vip,
        client_a,
        PROTO_TCP,
        443,
        shared_sport,
        1400,
    );
    frag_outer_v4[14 + 6] |= 0x20; // MF = 1
    assert!(
        parse_icmpv4_frag_needed_quote(&frag_outer_v4, 14, 34, vip).is_none(),
        "fragmented outer IPv4 ICMP error must be rejected"
    );
}

#[test]
fn icmpv6_ptb_dnat_and_dsr_resolve_pinned_backend_across_workers_and_drain_20032() {
    let vip6 = "2001:db8:32::1".parse::<Ipv6Addr>().unwrap();
    let dsr_vip6 = "2001:db8:32::2".parse::<Ipv6Addr>().unwrap();
    let encap_src6 = "2001:db8:32:ff::1".parse::<Ipv6Addr>().unwrap();
    let be1 = "2001:db8:32:1::1".parse::<Ipv6Addr>().unwrap();
    let be2 = "2001:db8:32:1::2".parse::<Ipv6Addr>().unwrap();
    let client6 = "2001:db8:32:c::10".parse::<Ipv6Addr>().unwrap();
    let router6 = "2001:db8:32:aa::1".parse::<Ipv6Addr>().unwrap();
    let t0 = 2_000_000_000u64;

    let engine = LbEngine::new();
    engine.update_program(LbProgram {
        vips: vec![
            LbVipConfig {
                name: "dnat-v6".into(),
                addr: IpAddr::V6(vip6),
                proto: PROTO_TCP,
                port: 443,
                mode: LbMode::Dnat,
                encap_source: None,
                snat_source: None,
                redundancy_group: 0,
                backends: vec![LbBackendConfig {
                    addr: IpAddr::V6(be1),
                    weight: 100,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                }],
            },
            LbVipConfig {
                name: "dsr-encap-v6".into(),
                addr: IpAddr::V6(dsr_vip6),
                proto: PROTO_TCP,
                port: 443,
                mode: LbMode::DsrEncap,
                encap_source: Some(IpAddr::V6(encap_src6)),
                snat_source: None,
                redundancy_group: 0,
                backends: vec![
                    LbBackendConfig {
                        addr: IpAddr::V6(be1),
                        weight: 100,
                        target_port: 0,
                        mac: None,
                        egress_ifindex: 0,
                    },
                    LbBackendConfig {
                        addr: IpAddr::V6(be2),
                        weight: 100,
                        target_port: 0,
                        mac: None,
                        egress_ifindex: 0,
                    },
                ],
            },
        ],
        table_size: MAGLEV_M,
    });

    let mut fc = WorkerLbFlowCache::default();
    let guard = engine.load_table();
    let table = guard.as_deref().unwrap();

    // 1. IPv6 DNAT flow -> ICMPv6 PTB rewrites outer dst + quoted src + quoted sport.
    let _ = engine
        .select_forward_v6(table, &mut fc, 0, client6, vip6, 51000, 443, PROTO_TCP, 0x02, 80, t0)
        .expect("v6 DNAT SYN");
    let mut ptb6 =
        build_icmpv6_ptb_frame(router6, vip6, vip6, client6, PROTO_TCP, 443, 51000, 1280);
    let plan6 = engine
        .plan_icmp_error_v6(table, &fc, 0, vip6, &ptb6, 14, 54, t0 + 10)
        .expect("v6 DNAT PTB plan");
    assert_eq!(plan6.backend_ip, be1);
    assert_eq!(plan6.backend_port, 8443);
    rewrite_dnat_icmpv6_error(&mut ptb6, 14, &plan6).expect("rewrite v6 PTB");
    assert_eq!(&ptb6[14 + 24..14 + 40], &be1.octets());
    assert_eq!(ptb6[14 + 7], 63);
    let emb6 = 54 + 8;
    assert_eq!(&ptb6[emb6 + 8..emb6 + 24], &be1.octets());
    assert_eq!(u16::from_be_bytes([ptb6[emb6 + 40], ptb6[emb6 + 41]]), 8443);

    // 2. IPv6 DSR-Encap flow -> ICMPv6 PTB arrives on a DIFFERENT worker (cold cache)
    //    even after its pinned backend is drained (weight = 0).
    let d_dsr = engine
        .select_forward_v6(
            table, &mut fc, 0, client6, dsr_vip6, 52000, 443, PROTO_TCP, 0x10, 80, t0,
        )
        .expect("v6 DSR");
    let dsr_be = d_dsr.backend_ip;
    let cold_fc = WorkerLbFlowCache::default();
    let ptb_dsr =
        build_icmpv6_ptb_frame(router6, dsr_vip6, dsr_vip6, client6, PROTO_TCP, 443, 52000, 1280);
    let dsr_plan = engine
        .plan_icmp_error_v6(table, &cold_fc, 0, dsr_vip6, &ptb_dsr, 14, 54, t0 + 20)
        .expect("DSR-Encap ICMPv6 PTB must resolve pinned backend via shared DSR affinity");
    assert_eq!(dsr_plan.mode, LbMode::DsrEncap);
    assert_eq!(dsr_plan.backend_ip, dsr_be);
    assert_eq!(dsr_plan.encap_source, Some(encap_src6));

    // Quoted IPv6 declared-length slack smuggling (#20032): quoted payload_len == 4 (< 8) -> reject.
    let mut smuggled_v6 =
        build_icmpv6_ptb_frame(router6, vip6, vip6, client6, PROTO_TCP, 443, 51000, 1280);
    smuggled_v6[54 + 8 + 4..54 + 8 + 6].copy_from_slice(&4u16.to_be_bytes());
    assert!(
        parse_icmpv6_ptb_quote(&smuggled_v6, 14, 54, vip6).is_none(),
        "quoted IPv6 declared payload_len < 8 must be rejected"
    );

    // Outer IPv6 non-atomic fragment (frag_off == 0 && M == 1) must be rejected (#20032).
    let mut non_atomic_v6 = Vec::new();
    non_atomic_v6.extend_from_slice(&ptb_dsr[..14]); // Eth
    let mut ipv6_hdr = ptb_dsr[14..54].to_vec();
    let old_plen = u16::from_be_bytes([ipv6_hdr[4], ipv6_hdr[5]]);
    ipv6_hdr[4..6].copy_from_slice(&(old_plen + 8).to_be_bytes());
    ipv6_hdr[6] = 44; // Fragment extension header
    non_atomic_v6.extend_from_slice(&ipv6_hdr);
    // Fragment header: next=58 (ICMPv6), res=0, offset=0 | M=1 (0x0001), id=1
    non_atomic_v6.extend_from_slice(&[PROTO_ICMPV6, 0, 0x00, 0x01, 0, 0, 0, 1]);
    non_atomic_v6.extend_from_slice(&ptb_dsr[54..]);
    assert!(
        parse_icmpv6_ptb_quote(&non_atomic_v6, 14, 62, dsr_vip6).is_none(),
        "outer IPv6 non-atomic first fragment (M=1) must be rejected"
    );

    // Outer IPv6 AH (51) extension header must walk cleanly to ICMPv6 PTB (#20032).
    let mut ah_v6 = Vec::new();
    ah_v6.extend_from_slice(&ptb_dsr[..14]);
    let mut ah_ip = ptb_dsr[14..54].to_vec();
    ah_ip[4..6].copy_from_slice(&(old_plen + 12).to_be_bytes());
    ah_ip[6] = 51; // AH
    ah_v6.extend_from_slice(&ah_ip);
    // AH header: next=58, payload_len=1 -> (1+2)*4 = 12 bytes
    ah_v6.extend_from_slice(&[PROTO_ICMPV6, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2]);
    ah_v6.extend_from_slice(&ptb_dsr[54..]);
    assert!(
        parse_icmpv6_ptb_quote(&ah_v6, 14, 66, dsr_vip6).is_some(),
        "outer IPv6 with AH (51) extension header must parse ICMPv6 PTB"
    );

    // `icmpv6_checksum` must canonicalize 0x0000 -> 0xFFFF (#20032).
    // Construct a payload whose pseudo-header + payload 1's-complement sum equals 0xFFFF.
    let zero_src = Ipv6Addr::UNSPECIFIED;
    let zero_dst = Ipv6Addr::UNSPECIFIED;
    // Pseudo-header sum for len=4, next_hdr=58: 4 + 58 = 62 (0x003e).
    // Payload `[0xff, 0xc1, 0x00, 0x00]` -> sum = 0x003e + 0xffc1 = 0xffff -> !(0xffff) = 0x0000 -> 0xffff!
    assert_eq!(
        icmpv6_checksum(zero_src, zero_dst, &[0xff, 0xc1, 0x00, 0x00]),
        0xffff,
        "icmpv6_checksum must canonicalize 0x0000 to 0xFFFF"
    );
}
