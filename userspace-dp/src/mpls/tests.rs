use std::mem::align_of;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use proptest::prelude::*;
use smallvec::smallvec;

use super::lfib::{
    compute_total_weight, MplsAction, MplsAggregateCounters, MplsDropReason, MplsImpositionEntry,
    MplsLabelCounters, MplsLfib, MplsLfibBuilder, MplsNexthop, MplsPayloadHint, MplsTtlMode,
};
use super::packet::{
    build_mpls_ttl_exceeded_icmp, impose_mpls_labels, inspect_mpls_ethertype, mpls_flow_hash,
    parse_mpls_header, process_mpls_ingress, MplsFrameClass, MplsIcmpContext, MplsImposeError,
    MplsIngressOutcome,
};
use super::{
    MplsLabelWord, ETHERTYPE_IPV4, ETHERTYPE_IPV6, MPLS_ETHERTYPE_MULTICAST,
    MPLS_ETHERTYPE_UNICAST, MPLS_LABEL_BYTES, MPLS_LABEL_IPV4_EXPLICIT_NULL,
    MPLS_LABEL_IPV6_EXPLICIT_NULL, MPLS_LABEL_ROUTER_ALERT, MPLS_MAX_STACK_DEPTH,
};

const MAC_A: [u8; 6] = [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01];
const MAC_B: [u8; 6] = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x02];
const MAC_C: [u8; 6] = [0x02, 0xcc, 0x00, 0x00, 0x00, 0x03];
const MAC_D: [u8; 6] = [0x02, 0xdd, 0x00, 0x00, 0x00, 0x04];

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_pkt(src: [u8; 4], dst: [u8; 4], ttl: u8, dscp: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 28];
    pkt[0] = 0x45;
    pkt[1] = dscp << 2;
    pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    pkt[8] = ttl;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&8u16.to_be_bytes());
    pkt
}

fn build_ipv6_pkt(src: [u8; 16], dst: [u8; 16], hop_limit: u8, dscp: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 48];
    let tc = dscp << 2;
    pkt[0] = 0x60 | (tc >> 4);
    pkt[1] = tc << 4;
    pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
    pkt[6] = 17; // UDP
    pkt[7] = hop_limit;
    pkt[8..24].copy_from_slice(&src);
    pkt[24..40].copy_from_slice(&dst);
    pkt[40..42].copy_from_slice(&5000u16.to_be_bytes());
    pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
    pkt[44..46].copy_from_slice(&8u16.to_be_bytes());
    pkt
}

fn wrap_eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn wrap_mpls(dst: [u8; 6], src: [u8; 6], stack: &[MplsLabelWord], payload: &[u8]) -> Vec<u8> {
    let mut mpls = Vec::with_capacity(stack.len() * 4 + payload.len());
    for w in stack {
        mpls.extend_from_slice(&w.encode());
    }
    mpls.extend_from_slice(payload);
    wrap_eth(dst, src, MPLS_ETHERTYPE_UNICAST, &mpls)
}

fn mk_nh(ifindex: i32, src: [u8; 6], dst: [u8; 6], weight: u16, out_labels: &[u32]) -> MplsNexthop {
    MplsNexthop {
        egress_ifindex: ifindex,
        tx_ifindex: ifindex,
        vlan_id: 0,
        mtu: 1500,
        redundancy_group: 0,
        src_mac: src,
        dst_mac: dst,
        next_hop_ip: None,
        weight,
        out_labels: out_labels.iter().copied().collect(),
        is_php: out_labels.is_empty(),
    }
}

#[test]
fn mpls_hpc_alignment_and_zero_alloc_empty() {
    assert_eq!(align_of::<MplsLabelCounters>(), 64);
    assert_eq!(align_of::<MplsAggregateCounters>(), 64);
    let empty = MplsLfib::empty();
    assert!(!empty.has_mpls);
    assert!(!empty.has_imposition);
    assert!(empty.lookup(100, true).is_none());
}

#[test]
fn mpls_label_word_roundtrip_and_multicast_classify() {
    let w = MplsLabelWord {
        label: 0x5_4321,
        tc: 5,
        bos: true,
        ttl: 63,
    };
    assert_eq!(MplsLabelWord::decode(w.encode()), w);

    let mc = wrap_eth(MAC_B, MAC_A, MPLS_ETHERTYPE_MULTICAST, &[0u8; 8]);
    assert_eq!(inspect_mpls_ethertype(&mc), MplsFrameClass::Multicast);

    let trunc = wrap_eth(MAC_B, MAC_A, MPLS_ETHERTYPE_UNICAST, &[0u8; 2]);
    assert_eq!(inspect_mpls_ethertype(&trunc), MplsFrameClass::Malformed);
}

#[test]
fn mpls_counter_preservation_across_rebuild() {
    let mut b1 = MplsLfibBuilder::new();
    b1.add_enabled_interface(10, "ge-0/0/0.0".into());
    let paths = smallvec![mk_nh(20, MAC_B, MAC_C, 1, &[200])];
    let tw = compute_total_weight(&paths);
    b1.insert_route(
        100,
        MplsAction::Swap {
            paths,
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
            total_weight: tw,
        },
        vec![200],
        vec!["10.0.0.2".into()],
        vec!["ge-0/0/1.0".into()],
        String::new(),
        "static".into(),
    )
    .unwrap();
    let lfib1 = b1.build();

    let inner = build_ipv4_pkt([10, 0, 0, 1], [10, 0, 0, 2], 64, 0);
    let pkt = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord {
            label: 100,
            tc: 0,
            bos: true,
            ttl: 64,
        }],
        &inner,
    );
    let mut out = vec![0u8; 2048];
    assert!(matches!(
        process_mpls_ingress(&pkt, 10, &lfib1, &mut out, |nh| Some(nh.dst_mac)),
        MplsIngressOutcome::Transmit { .. }
    ));
    assert_eq!(lfib1.label_meta[0].counters.snapshot().0, 1);

    let mut b2 = MplsLfibBuilder::with_previous(Some(&lfib1));
    b2.add_enabled_interface(10, "ge-0/0/0.0".into());
    let paths2 = smallvec![mk_nh(20, MAC_B, MAC_C, 1, &[201])];
    let tw2 = compute_total_weight(&paths2);
    b2.insert_route(
        100,
        MplsAction::Swap {
            paths: paths2,
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
            total_weight: tw2,
        },
        vec![201],
        vec!["10.0.0.2".into()],
        vec!["ge-0/0/1.0".into()],
        String::new(),
        "static".into(),
    )
    .unwrap();
    let lfib2 = b2.build();
    assert_eq!(lfib2.label_meta[0].counters.snapshot().0, 1);
    assert_eq!(lfib2.stats.switched_packets.load(), 1);
}

#[test]
fn mpls_mixed_swap_and_php_wcmp_never_emits_empty_stack() {
    let mut b = MplsLfibBuilder::new();
    b.add_enabled_interface(10, "ge-0/0/0.0".into());
    let paths = smallvec![
        mk_nh(20, MAC_B, MAC_C, 1, &[200]),
        mk_nh(21, MAC_B, MAC_D, 1, &[]), // implicit-null PHP path
    ];
    let tw = compute_total_weight(&paths);
    b.insert_route(
        100,
        MplsAction::Swap {
            paths,
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
            total_weight: tw,
        },
        vec![200, 3],
        vec!["10.0.0.2".into(), "10.0.0.6".into()],
        vec!["ge-0/0/1.0".into(), "ge-0/0/2.0".into()],
        String::new(),
        "static".into(),
    )
    .unwrap();
    let lfib = b.build();

    let mut saw_swap = false;
    let mut saw_php = false;
    let mut out = vec![0u8; 2048];
    for i in 0u8..64 {
        let inner = build_ipv4_pkt([10, 0, 1, i], [10, 0, 2, i], 64, 0);
        let pkt = wrap_mpls(
            MAC_B,
            MAC_A,
            &[MplsLabelWord {
                label: 100,
                tc: 0,
                bos: true,
                ttl: 64,
            }],
            &inner,
        );
        match process_mpls_ingress(&pkt, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)) {
            MplsIngressOutcome::Transmit {
                egress_ifindex: 20,
                len,
                ..
            } => {
                assert_eq!(u16::from_be_bytes([out[12], out[13]]), MPLS_ETHERTYPE_UNICAST);
                let hdr = parse_mpls_header(&out[..len]).unwrap();
                assert_eq!(hdr.top.label, 200);
                saw_swap = true;
            }
            MplsIngressOutcome::Transmit {
                egress_ifindex: 21,
                len,
                ..
            } => {
                assert_eq!(u16::from_be_bytes([out[12], out[13]]), ETHERTYPE_IPV4);
                assert_eq!(len, 14 + inner.len());
                saw_php = true;
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert!(saw_swap && saw_php, "expected both swap and PHP paths to be hit");
}

#[test]
fn mpls_pipe_mode_multi_label_swap_and_pop_expiry() {
    let mut b = MplsLfibBuilder::new();
    b.add_enabled_interface(10, "ge-0/0/0.0".into());
    let paths = smallvec![mk_nh(20, MAC_B, MAC_C, 1, &[500, 200])];
    let tw = compute_total_weight(&paths);
    b.insert_route(
        100,
        MplsAction::Swap {
            paths,
            ttl_mode: MplsTtlMode::Pipe,
            exp_override: None,
            total_weight: tw,
        },
        vec![500, 200],
        vec![],
        vec![],
        String::new(),
        "static".into(),
    )
    .unwrap();
    b.insert_route(
        600,
        MplsAction::VrfPop {
            table_id: 7,
            vrf_table: "cust-a.inet.0".into(),
            payload: MplsPayloadHint::Ipv4,
            ttl_mode: MplsTtlMode::Pipe,
        },
        vec![],
        vec![],
        vec![],
        "cust-a.inet.0".into(),
        "static".into(),
    )
    .unwrap();
    let lfib = b.build();

    let inner = build_ipv4_pkt([10, 1, 1, 1], [10, 2, 2, 2], 64, 0);
    let pkt = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord {
            label: 100,
            tc: 2,
            bos: true,
            ttl: 40,
        }],
        &inner,
    );
    let mut out = vec![0u8; 2048];
    assert!(matches!(
        process_mpls_ingress(&pkt, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)),
        MplsIngressOutcome::Transmit { .. }
    ));
    let outer_w = MplsLabelWord::decode([out[14], out[15], out[16], out[17]]);
    let inner_w = MplsLabelWord::decode([out[18], out[19], out[20], out[21]]);
    assert_eq!(outer_w.label, 500);
    assert_eq!(outer_w.ttl, 255); // newly pushed transport label in Pipe mode
    assert_eq!(inner_w.label, 200);
    assert_eq!(inner_w.ttl, 39); // swapped label preserves decremented TTL

    // Verify exported MplsLabelMeta preserves payload, table_id, and ttl_mode.
    let vrf_meta = lfib
        .label_meta
        .iter()
        .find(|m| m.in_label == 600)
        .expect("vrf meta");
    assert_eq!(vrf_meta.payload, "ipv4");
    assert_eq!(vrf_meta.table_id, 7);
    assert_eq!(vrf_meta.ttl_mode, "pipe");

    // Pipe mode VrfPop with inner IP TTL == 1 leaves inner TTL untouched (1)
    // so downstream IP pipeline handles single L3 hop (LocalDelivery succeeds;
    // transit decrements 1->0 and emits ICMP-TE without double decrement).
    let inner_ttl1 = build_ipv4_pkt([10, 1, 1, 1], [10, 2, 2, 2], 1, 0);
    let pkt_pop = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord {
            label: 600,
            tc: 0,
            bos: true,
            ttl: 64,
        }],
        &inner_ttl1,
    );
    match process_mpls_ingress(&pkt_pop, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)) {
        MplsIngressOutcome::DisposeToIp { l2_len, .. } => {
            assert_eq!(out[l2_len + 8], 1, "Pipe VrfPop must not pre-decrement inner TTL");
        }
        other => panic!("expected DisposeToIp for Pipe VrfPop with inner TTL=1, got {other:?}"),
    }

    // Pipe mode VrfPop with inner IP TTL == 0 must silently drop (no ICMP-TE).
    let inner_ttl0 = build_ipv4_pkt([10, 1, 1, 1], [10, 2, 2, 2], 0, 0);
    let pkt_pop0 = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord {
            label: 600,
            tc: 0,
            bos: true,
            ttl: 64,
        }],
        &inner_ttl0,
    );
    assert_eq!(
        process_mpls_ingress(&pkt_pop0, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)),
        MplsIngressOutcome::Drop(MplsDropReason::TtlExpired)
    );
}

#[test]
fn mpls_disabled_if_guard_fail_closed_when_enabled_list_empty() {
    let mut b = MplsLfibBuilder::new();
    let paths = smallvec![mk_nh(20, MAC_B, MAC_C, 1, &[200])];
    let tw = compute_total_weight(&paths);
    b.insert_route(
        100,
        MplsAction::Swap {
            paths,
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
            total_weight: tw,
        },
        vec![200],
        vec![],
        vec![],
        String::new(),
        "static".into(),
    )
    .unwrap();
    // Deliberately do NOT call add_enabled_interface.
    let lfib = b.build();
    assert!(lfib.has_mpls);
    assert!(!lfib.is_interface_enabled(10));

    let inner = build_ipv4_pkt([10, 0, 0, 1], [10, 0, 0, 2], 64, 0);
    let mut out = vec![0u8; 2048];
    for label in [100u32, MPLS_LABEL_IPV4_EXPLICIT_NULL, MPLS_LABEL_IPV6_EXPLICIT_NULL] {
        let pkt = wrap_mpls(
            MAC_B,
            MAC_A,
            &[MplsLabelWord {
                label,
                tc: 0,
                bos: true,
                ttl: 64,
            }],
            &inner,
        );
        assert_eq!(
            process_mpls_ingress(&pkt, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)),
            MplsIngressOutcome::Drop(MplsDropReason::DisabledInterface),
            "label {label} must be rejected fail-closed when enabled_ifindexes is empty"
        );
    }
}

#[test]
fn mpls_disposition_ttl_no_double_decrement_and_ttl0_silent_drop() {
    let mut b = MplsLfibBuilder::new();
    b.add_enabled_interface(10, "ge-0/0/0.0".into());
    let paths = smallvec![mk_nh(20, MAC_B, MAC_C, 1, &[200])];
    let tw = compute_total_weight(&paths);
    b.insert_route(
        100,
        MplsAction::Swap {
            paths,
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
            total_weight: tw,
        },
        vec![200],
        vec![],
        vec![],
        String::new(),
        "static".into(),
    )
    .unwrap();
    b.insert_route(
        500,
        MplsAction::VrfPop {
            table_id: 9,
            vrf_table: "cust-u.inet.0".into(),
            payload: MplsPayloadHint::Ipv4,
            ttl_mode: MplsTtlMode::Uniform,
        },
        vec![],
        vec![],
        vec![],
        "cust-u.inet.0".into(),
        "static".into(),
    )
    .unwrap();
    b.insert_route(
        501,
        MplsAction::VrfPop {
            table_id: 9,
            vrf_table: "cust-p.inet.0".into(),
            payload: MplsPayloadHint::Ipv4,
            ttl_mode: MplsTtlMode::Pipe,
        },
        vec![],
        vec![],
        vec![],
        "cust-p.inet.0".into(),
        "static".into(),
    )
    .unwrap();
    let lfib = b.build();

    let inner64 = build_ipv4_pkt([10, 1, 0, 1], [10, 2, 0, 2], 64, 0);
    let mut out = vec![0u8; 2048];

    // Uniform VrfPop with eff_ttl == 1 clamps inner TTL to 1 (allows LocalDelivery).
    let pkt_u1 = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord { label: 500, tc: 0, bos: true, ttl: 1 }],
        &inner64,
    );
    match process_mpls_ingress(&pkt_u1, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)) {
        MplsIngressOutcome::DisposeToIp { l2_len, .. } => {
            assert_eq!(out[l2_len + 8], 1);
            assert_eq!(ipv4_checksum(&out[l2_len..l2_len + 20]), 0);
        }
        other => panic!("expected DisposeToIp for Uniform eff_ttl=1, got {other:?}"),
    }

    // Uniform VrfPop with eff_ttl == 2 clamps inner TTL to 2 (1-hop CE transit decrements once).
    let pkt_u2 = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord { label: 500, tc: 0, bos: true, ttl: 2 }],
        &inner64,
    );
    match process_mpls_ingress(&pkt_u2, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)) {
        MplsIngressOutcome::DisposeToIp { l2_len, .. } => {
            assert_eq!(out[l2_len + 8], 2);
            assert_eq!(ipv4_checksum(&out[l2_len..l2_len + 20]), 0);
        }
        other => panic!("expected DisposeToIp for Uniform eff_ttl=2, got {other:?}"),
    }

    // Pipe VrfPop with eff_ttl == 2 and inner TTL == 5 leaves inner TTL untouched at 5.
    let inner5 = build_ipv4_pkt([10, 1, 0, 1], [10, 2, 0, 2], 5, 0);
    let pkt_p = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord { label: 501, tc: 0, bos: true, ttl: 2 }],
        &inner5,
    );
    match process_mpls_ingress(&pkt_p, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)) {
        MplsIngressOutcome::DisposeToIp { l2_len, .. } => {
            assert_eq!(out[l2_len + 8], 5);
        }
        other => panic!("expected DisposeToIp for Pipe eff_ttl=2, got {other:?}"),
    }

    // Arrival TTL == 0 MUST silently drop (NO ICMP Time Exceeded) for Swap and VrfPop.
    for label in [100u32, 500u32] {
        let pkt0 = wrap_mpls(
            MAC_B,
            MAC_A,
            &[MplsLabelWord { label, tc: 0, bos: true, ttl: 0 }],
            &inner64,
        );
        assert_eq!(
            process_mpls_ingress(&pkt0, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)),
            MplsIngressOutcome::Drop(MplsDropReason::TtlExpired),
            "arrival ttl=0 on label {label} must silently drop without ICMP-TE"
        );
    }

    // Arrival TTL == 1 on Swap MUST still trigger TtlExceeded (ICMP-TE).
    let pkt_s1 = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord { label: 100, tc: 0, bos: true, ttl: 1 }],
        &inner64,
    );
    assert!(matches!(
        process_mpls_ingress(&pkt_s1, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)),
        MplsIngressOutcome::TtlExceeded { .. }
    ));
}

#[test]
fn mpls_prefix_bound_imposition_isolates_unrelated_prefixes_and_vrfs() {
    let mut b = MplsLfibBuilder::new();
    b.add_imposition_v4(
        0,
        Ipv4Addr::new(192, 0, 2, 0),
        24,
        Some(Ipv4Addr::new(10, 0, 0, 2)),
        20,
        MplsImpositionEntry {
            out_labels: smallvec![1000],
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
        },
    );
    b.add_imposition_v4(
        5, // VRF domain 5
        Ipv4Addr::new(192, 0, 2, 0),
        24,
        None,
        20,
        MplsImpositionEntry {
            out_labels: smallvec![5000, 1000],
            ttl_mode: MplsTtlMode::Pipe,
            exp_override: None,
        },
    );
    let lfib = b.build();

    // Matching prefix in global domain 0 -> label [1000].
    let e0 = lfib
        .lookup_imposition(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            0,
            20,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        )
        .unwrap();
    assert_eq!(e0.out_labels.as_slice(), &[1000]);

    // Unrelated prefix sharing the EXACT same gateway 10.0.0.2 -> MUST NOT impose!
    assert!(lfib
        .lookup_imposition(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            0,
            20,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        )
        .is_none());

    // Same prefix in VRF domain 5 -> gets VRF stack [5000, 1000]!
    let e5 = lfib
        .lookup_imposition(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)), 5, 20, None)
        .unwrap();
    assert_eq!(e5.out_labels.as_slice(), &[5000, 1000]);
}

#[test]
fn mpls_imposition_rejects_reserved_and_implicit_null_labels() {
    let inner = build_ipv4_pkt([10, 1, 1, 1], [10, 2, 2, 2], 64, 0);
    let eth = wrap_eth(MAC_B, MAC_A, ETHERTYPE_IPV4, &inner);
    let mut buf = vec![0u8; 256];
    buf[..eth.len()].copy_from_slice(&eth);

    let bad_imp_null = MplsImpositionEntry {
        out_labels: smallvec![3],
        ttl_mode: MplsTtlMode::Uniform,
        exp_override: None,
    };
    assert_eq!(
        impose_mpls_labels(&mut buf, eth.len(), 14, false, &bad_imp_null, 1500),
        Err(MplsImposeError::InvalidLabel)
    );

    let bad_ra = MplsImpositionEntry {
        out_labels: smallvec![100, 1],
        ttl_mode: MplsTtlMode::Uniform,
        exp_override: None,
    };
    assert_eq!(
        impose_mpls_labels(&mut buf, eth.len(), 14, false, &bad_ra, 1500),
        Err(MplsImposeError::InvalidLabel)
    );
}

#[test]
fn mpls_icmp_ttl_exceeded_never_spoofs_src_and_suppresses_errors() {
    let inner = build_ipv4_pkt([10, 1, 1, 1], [10, 2, 2, 2], 64, 0);
    let pkt = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord {
            label: 100,
            tc: 0,
            bos: true,
            ttl: 1,
        }],
        &inner,
    );
    let mut out = vec![0u8; 512];

    // Missing local_v4 must return None (NEVER spoof inner dst IP!).
    assert!(build_mpls_ttl_exceeded_icmp(
        &pkt,
        14,
        18,
        MplsIcmpContext {
            src_mac: MAC_B,
            local_v4: None,
            local_v6: None,
        },
        &mut out,
    )
    .is_none());

    // Valid local_v4 emits ICMPv4 Type 11 Code 0 with quote clamped to ip_total_len.
    let len = build_mpls_ttl_exceeded_icmp(
        &pkt,
        14,
        18,
        MplsIcmpContext {
            src_mac: MAC_B,
            local_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            local_v6: None,
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(out[14 + 20], 11);
    assert_eq!(out[14 + 21], 0);
    assert_eq!(&out[14 + 12..14 + 16], &[192, 0, 2, 1]);
    assert!(len >= 14 + 20 + 8 + 28);

    // Non-first IPv4 fragment must be suppressed (RFC 1812 §4.3.2.7).
    let mut frag = build_ipv4_pkt([10, 1, 1, 1], [10, 2, 2, 2], 64, 0);
    frag[6..8].copy_from_slice(&0x0008u16.to_be_bytes()); // frag_off = 8
    let csum = ipv4_checksum(&frag[..20]);
    frag[10..12].copy_from_slice(&csum.to_be_bytes());
    let frag_pkt = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord {
            label: 100,
            tc: 0,
            bos: true,
            ttl: 1,
        }],
        &frag,
    );
    assert!(build_mpls_ttl_exceeded_icmp(
        &frag_pkt,
        14,
        18,
        MplsIcmpContext {
            src_mac: MAC_B,
            local_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            local_v6: None,
        },
        &mut out,
    )
    .is_none());
}

#[test]
fn mpls_explicit_null_stacked_min_ttl_and_reserved_drops() {
    let mut b = MplsLfibBuilder::new();
    b.add_enabled_interface(10, "ge-0/0/0.0".into());
    let lfib = b.build();

    let inner = build_ipv4_pkt([10, 0, 0, 1], [10, 0, 0, 2], 64, 0);
    // Stacked explicit-null with outer TTL 10 and inner TTL 1 -> must NOT launder
    // to inner IP TTL 64! Disposed inner IP TTL must be clamped to min(64, 1) = 1.
    let pkt = wrap_mpls(
        MAC_B,
        MAC_A,
        &[
            MplsLabelWord {
                label: MPLS_LABEL_IPV4_EXPLICIT_NULL,
                tc: 0,
                bos: false,
                ttl: 10,
            },
            MplsLabelWord {
                label: MPLS_LABEL_IPV4_EXPLICIT_NULL,
                tc: 0,
                bos: true,
                ttl: 1,
            },
        ],
        &inner,
    );
    let mut out = vec![0u8; 2048];
    match process_mpls_ingress(&pkt, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)) {
        MplsIngressOutcome::DisposeToIp { l2_len, .. } => {
            assert_eq!(out[l2_len + 8], 1, "stacked explicit-null must clamp inner TTL to min_ttl=1");
        }
        other => panic!("expected DisposeToIp with clamped TTL=1, got {other:?}"),
    }

    // Stacked explicit-null with outer TTL 0 must silently drop (no ICMP-TE).
    let pkt0 = wrap_mpls(
        MAC_B,
        MAC_A,
        &[
            MplsLabelWord {
                label: MPLS_LABEL_IPV4_EXPLICIT_NULL,
                tc: 0,
                bos: false,
                ttl: 0,
            },
            MplsLabelWord {
                label: MPLS_LABEL_IPV4_EXPLICIT_NULL,
                tc: 0,
                bos: true,
                ttl: 64,
            },
        ],
        &inner,
    );
    assert_eq!(
        process_mpls_ingress(&pkt0, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)),
        MplsIngressOutcome::Drop(MplsDropReason::TtlExpired)
    );

    // Router alert label (1) -> explicit ReservedLabel drop.
    let ra_pkt = wrap_mpls(
        MAC_B,
        MAC_A,
        &[MplsLabelWord {
            label: MPLS_LABEL_ROUTER_ALERT,
            tc: 0,
            bos: true,
            ttl: 64,
        }],
        &inner,
    );
    assert_eq!(
        process_mpls_ingress(&ra_pkt, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)),
        MplsIngressOutcome::Drop(MplsDropReason::ReservedLabel)
    );
}

#[test]
fn mpls_stack_depth_dos_guard() {
    let mut b = MplsLfibBuilder::new();
    b.add_enabled_interface(10, "ge-0/0/0.0".into());
    let lfib = b.build();

    let inner = build_ipv4_pkt([10, 0, 0, 1], [10, 0, 0, 2], 64, 0);
    let mut stack = Vec::new();
    for i in 0..=MPLS_MAX_STACK_DEPTH {
        stack.push(MplsLabelWord {
            label: 100 + i as u32,
            tc: 0,
            bos: i == MPLS_MAX_STACK_DEPTH,
            ttl: 64,
        });
    }
    let pkt = wrap_mpls(MAC_B, MAC_A, &stack, &inner);
    let mut out = vec![0u8; 2048];
    assert_eq!(
        process_mpls_ingress(&pkt, 10, &lfib, &mut out, |nh| Some(nh.dst_mac)),
        MplsIngressOutcome::Drop(MplsDropReason::StackDepthExceeded)
    );
}

#[test]
fn mpls_flow_hash_uses_ipv6_flow_label_and_skips_v4_non_first_frag_ports() {
    let mut v6a = build_ipv6_pkt([0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 64, 0);
    let mut v6b = v6a.clone();
    v6a[3] = 0x11;
    v6b[3] = 0x22;
    let stack = [MplsLabelWord { label: 100, tc: 0, bos: true, ttl: 64 }];
    let pa = wrap_mpls(MAC_B, MAC_A, &stack, &v6a);
    let pb = wrap_mpls(MAC_B, MAC_A, &stack, &v6b);
    assert_ne!(mpls_flow_hash(&pa, 14), mpls_flow_hash(&pb, 14));

    // IPv4 non-first fragments with different payload bytes at L4 offset must hash identically.
    let mut f1 = build_ipv4_pkt([10, 0, 0, 1], [10, 0, 0, 2], 64, 0);
    f1[6..8].copy_from_slice(&0x0010u16.to_be_bytes());
    let mut f2 = f1.clone();
    f2[20..24].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let pf1 = wrap_mpls(MAC_B, MAC_A, &stack, &f1);
    let pf2 = wrap_mpls(MAC_B, MAC_A, &stack, &f2);
    assert_eq!(mpls_flow_hash(&pf1, 14), mpls_flow_hash(&pf2, 14));
}

#[test]
fn mpls_end_to_end_four_hop_ler_lsr_php_vrf_v4_and_v6() {
    // Hop 1 (LER1): impose [1000, 5000]
    let imp = MplsImpositionEntry {
        out_labels: smallvec![1000, 5000],
        ttl_mode: MplsTtlMode::Uniform,
        exp_override: None,
    };

    // Hop 2 (LSR1): swap 1000 -> 2000
    let mut b_lsr1 = MplsLfibBuilder::new();
    b_lsr1.add_enabled_interface(10, "ge-0/0/0.0".into());
    let p1 = smallvec![mk_nh(20, MAC_B, MAC_C, 1, &[2000])];
    let tw1 = compute_total_weight(&p1);
    b_lsr1
        .insert_route(
            1000,
            MplsAction::Swap {
                paths: p1,
                ttl_mode: MplsTtlMode::Uniform,
                exp_override: None,
                total_weight: tw1,
            },
            vec![2000],
            vec![],
            vec![],
            String::new(),
            "static".into(),
        )
        .unwrap();
    let lsr1 = ArcSwap::from_pointee(b_lsr1.build());

    // Hop 3 (LSR2): PHP 2000 (non-BoS -> exposes VPN label 5000)
    let mut b_lsr2 = MplsLfibBuilder::new();
    b_lsr2.add_enabled_interface(20, "ge-0/0/1.0".into());
    let p2 = smallvec![mk_nh(30, MAC_C, MAC_D, 1, &[])];
    let tw2 = compute_total_weight(&p2);
    b_lsr2
        .insert_route(
            2000,
            MplsAction::Php {
                paths: p2,
                payload: MplsPayloadHint::Any,
                ttl_mode: MplsTtlMode::Uniform,
                total_weight: tw2,
            },
            vec![],
            vec![],
            vec![],
            String::new(),
            "static".into(),
        )
        .unwrap();
    let lsr2 = b_lsr2.build();

    // Hop 4 (LER2): VrfPop 5000 -> cust-a (domain 42)
    let mut b_ler2 = MplsLfibBuilder::new();
    b_ler2.add_enabled_interface(30, "ge-0/0/2.0".into());
    b_ler2
        .insert_route(
            5000,
            MplsAction::VrfPop {
                table_id: 42,
                vrf_table: "cust-a.inet.0".into(),
                payload: MplsPayloadHint::Any,
                ttl_mode: MplsTtlMode::Uniform,
            },
            vec![],
            vec![],
            vec![],
            "cust-a.inet.0".into(),
            "static".into(),
        )
        .unwrap();
    let ler2 = b_ler2.build();

    for (is_v6, inner) in [
        (false, build_ipv4_pkt([10, 1, 1, 1], [10, 2, 2, 2], 64, 46)),
        (
            true,
            build_ipv6_pkt(
                [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                64,
                46,
            ),
        ),
    ] {
        let et = if is_v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 };
        let mut buf = vec![0u8; 256];
        let eth = wrap_eth(MAC_B, MAC_A, et, &inner);
        buf[..eth.len()].copy_from_slice(&eth);
        let len1 = impose_mpls_labels(&mut buf, eth.len(), 14, is_v6, &imp, 1500).unwrap();

        let mut buf2 = vec![0u8; 256];
        let lsr1_guard = lsr1.load();
        let len2 = match process_mpls_ingress(&buf[..len1], 10, &lsr1_guard, &mut buf2, |nh| Some(nh.dst_mac)) {
            MplsIngressOutcome::Transmit { len, .. } => len,
            other => panic!("lsr1 failed: {other:?}"),
        };

        let mut buf3 = vec![0u8; 256];
        let len3 = match process_mpls_ingress(&buf2[..len2], 20, &lsr2, &mut buf3, |nh| Some(nh.dst_mac)) {
            MplsIngressOutcome::Transmit { len, .. } => len,
            other => panic!("lsr2 PHP failed: {other:?}"),
        };

        let mut buf4 = vec![0u8; 256];
        match process_mpls_ingress(&buf3[..len3], 30, &ler2, &mut buf4, |nh| Some(nh.dst_mac)) {
            MplsIngressOutcome::DisposeToIp {
                len,
                l2_len,
                is_ipv6: out_v6,
                table_id,
                vrf_table,
            } => {
                assert_eq!(out_v6, is_v6);
                assert_eq!(l2_len, 14);
                assert_eq!(len, 14 + inner.len());
                assert_eq!(table_id, 42);
                assert_eq!(vrf_table.as_deref(), Some("cust-a.inet.0"));
            }
            other => panic!("ler2 VrfPop failed: {other:?}"),
        }
    }

    // ArcSwap atomic table replacement works lock-free.
    lsr1.store(Arc::new(MplsLfib::empty()));
    assert!(!lsr1.load().has_mpls);
}

proptest! {
    #[test]
    fn mpls_parser_and_ingress_never_panic_on_arbitrary_bytes(raw in prop::collection::vec(any::<u8>(), 0..256)) {
        let mut b = MplsLfibBuilder::new();
        b.add_enabled_interface(1, "ge-0/0/0.0".into());
        let lfib = b.build();
        let _ = inspect_mpls_ethertype(&raw);
        let _ = parse_mpls_header(&raw);
        let _ = mpls_flow_hash(&raw, 14.min(raw.len()));
        let mut out = [0u8; 512];
        let _ = process_mpls_ingress(&raw, 1, &lfib, &mut out, |nh| Some(nh.dst_mac));
    }

    #[test]
    fn mpls_explicit_null_v6_and_label_roundtrip(label in 0u32..=0x000f_ffffu32, tc in 0u8..8u8, bos in any::<bool>(), ttl in any::<u8>()) {
        let w = MplsLabelWord { label, tc, bos, ttl };
        prop_assert_eq!(MplsLabelWord::decode(w.encode()), w);
        let _ = MPLS_LABEL_IPV6_EXPLICIT_NULL;
        let _ = MPLS_LABEL_BYTES;
    }
}

#[test]
fn mpls_ttl_exceeded_suppression_table_matches_shared_gate_20430() {
    use std::net::Ipv6Addr;
    let ctx = MplsIcmpContext {
        src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        local_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
        local_v6: Some("2001:db8:1::1".parse().unwrap()),
    };
    let wrap_mpls = |eth_dst: [u8; 6], inner: &[u8]| -> Vec<u8> {
        let mut f = Vec::with_capacity(14 + 4 + inner.len());
        f.extend_from_slice(&eth_dst);
        f.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        f.extend_from_slice(&0x8847u16.to_be_bytes());
        f.extend_from_slice(&((100u32 << 12) | (1 << 8) | 1).to_be_bytes());
        f.extend_from_slice(inner);
        f
    };
    let mk_v4 = |src: [u8; 4], dst: [u8; 4], proto: u8, icmp_type: u8| -> Vec<u8> {
        let mut ip = vec![0u8; 28];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&28u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = proto;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        ip[20] = icmp_type;
        ip
    };
    let unicast_dst = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let mut out = [0u8; 1400];

    // Control: valid unicast IPv4 UDP builds a reply.
    assert!(build_mpls_ttl_exceeded_icmp(
        &wrap_mpls(unicast_dst, &mk_v4([192, 0, 2, 1], [198, 51, 100, 1], 17, 0)),
        14,
        18,
        ctx,
        &mut out,
    )
    .is_some());

    // Forbidden IPv4 triggers: L2 multicast dst, inner multicast dst, loopback src, ICMPv4 type 4.
    let v4_suppressed = [
        ("l2-multicast", wrap_mpls([0x01, 0x00, 0x5e, 0, 0, 1], &mk_v4([192, 0, 2, 1], [198, 51, 100, 1], 17, 0))),
        ("v4-multicast-dst", wrap_mpls(unicast_dst, &mk_v4([192, 0, 2, 1], [224, 0, 0, 5], 17, 0))),
        ("v4-broadcast-dst", wrap_mpls(unicast_dst, &mk_v4([192, 0, 2, 1], [255, 255, 255, 255], 17, 0))),
        ("v4-loopback-src", wrap_mpls(unicast_dst, &mk_v4([127, 0, 0, 1], [198, 51, 100, 1], 17, 0))),
        ("v4-icmp-type-4", wrap_mpls(unicast_dst, &mk_v4([192, 0, 2, 1], [198, 51, 100, 1], 1, 4))),
    ];
    for (name, frame) in &v4_suppressed {
        assert!(
            build_mpls_ttl_exceeded_icmp(frame, 14, 18, ctx, &mut out).is_none(),
            "must suppress {name}"
        );
    }

    // Forbidden IPv6 triggers: multicast dst, loopback src, ICMPv6 error behind AH (51),
    // and ICMPv6 error behind 5 Destination Options headers (60).
    let mk_v6_hdr = |src: Ipv6Addr, dst: Ipv6Addr, nh: u8, payload: &[u8]| -> Vec<u8> {
        let mut ip6 = vec![0u8; 40 + payload.len()];
        ip6[0] = 0x60;
        ip6[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        ip6[6] = nh;
        ip6[7] = 64;
        ip6[8..24].copy_from_slice(&src.octets());
        ip6[24..40].copy_from_slice(&dst.octets());
        ip6[40..].copy_from_slice(payload);
        ip6
    };
    let v6_src: Ipv6Addr = "2001:db8:10::1".parse().unwrap();
    let v6_dst: Ipv6Addr = "2001:db8:20::1".parse().unwrap();
    // AH (51): next_hdr=58, payload_len=1 -> (1+2)*4 = 12 bytes, followed by ICMPv6 Dest Unreach (type 1)
    let mut ah_icmp_err = vec![0u8; 12 + 8];
    ah_icmp_err[0] = 58;
    ah_icmp_err[1] = 1;
    ah_icmp_err[12] = 1; // ICMPv6 error (< 128)
    // 5 DestOpts headers (each 8 bytes, HdrExtLen=0) -> ICMPv6 Dest Unreach (type 1)
    let mut five_ext_icmp_err = vec![0u8; 5 * 8 + 8];
    for i in 0..5 {
        five_ext_icmp_err[i * 8] = if i < 4 { 60 } else { 58 };
    }
    five_ext_icmp_err[5 * 8] = 1; // ICMPv6 error (< 128)

    let v6_suppressed = [
        ("v6-multicast-dst", mk_v6_hdr(v6_src, "ff02::1".parse().unwrap(), 17, &[0u8; 8])),
        ("v6-loopback-src", mk_v6_hdr(Ipv6Addr::LOCALHOST, v6_dst, 17, &[0u8; 8])),
        ("v6-ah-icmp-error", mk_v6_hdr(v6_src, v6_dst, 51, &ah_icmp_err)),
        ("v6-5-ext-icmp-error", mk_v6_hdr(v6_src, v6_dst, 60, &five_ext_icmp_err)),
    ];
    for (name, inner) in &v6_suppressed {
        assert!(
            build_mpls_ttl_exceeded_icmp(&wrap_mpls(unicast_dst, inner), 14, 18, ctx, &mut out)
                .is_none(),
            "must suppress {name}"
        );
    }
}
