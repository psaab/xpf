//! Campaign 2 regression tests for `afxdp::mpls_stage` (#19973, #20029, #20424, #20430).

use super::*;
use crate::mpls::lfib::MplsDropReason;
use crate::mpls::{MplsAction, MplsLfibBuilder, MplsNexthop, MplsTtlMode};
use smallvec::smallvec;

fn test_egress(src_mac: [u8; 6]) -> EgressInterface {
    EgressInterface {
        bind_ifindex: 10,
        vlan_id: 0,
        mtu: 1500,
        src_mac,
        zone_id: 0,
        redundancy_group: 0,
        primary_v4: None,
        primary_v6: None,
    }
}

#[test]
fn mpls_ttl_exceeded_v6_selects_global_or_lo0_never_ll_offlink_20424() {
    let make_v6_mpls_frame = |src_v6: Ipv6Addr| -> Vec<u8> {
        let mut f = vec![0u8; 14 + 4 + 40 + 8];
        f[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        f[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        f[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
        f[14..18].copy_from_slice(&((100u32 << 12) | (1 << 8) | 1).to_be_bytes());
        let ip = &mut f[18..];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&8u16.to_be_bytes());
        ip[6] = 17;
        ip[7] = 64;
        ip[8..24].copy_from_slice(&src_v6.octets());
        ip[24..40].copy_from_slice(&"2001:db8:2::2".parse::<Ipv6Addr>().unwrap().octets());
        f
    };
    let offlink_src: Ipv6Addr = "2001:db8:99::1".parse().unwrap();
    let onlink_src: Ipv6Addr = "fe80::99".parse().unwrap();
    let ll_self: Ipv6Addr = "fe80::1".parse().unwrap();
    let global_self: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    let lo0_self: Ipv6Addr = "2001:db8:ff::1".parse().unwrap();

    let base_fwd = |connected: Vec<ConnectedRouteV6>, add_lo0_name: bool| -> ForwardingState {
        let mut fwd = ForwardingState::default();
        fwd.egress.insert(10, test_egress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]));
        if add_lo0_name {
            fwd.ifindex_to_config_name.insert(1, "lo0.0".to_string());
        }
        fwd.connected_v6 = connected;
        fwd
    };

    // 1. Dual-addressed ingress with fe80 listed BEFORE global: must pick global.
    let fwd_dual = base_fwd(
        vec![
            ConnectedRouteV6 {
                table: "inet6.0".into(),
                ifindex: 10,
                host: ll_self,
                prefix: PrefixV6::from_net(ipnet::Ipv6Net::new(ll_self, 64).unwrap()),
                scope: 0,
                tunnel_endpoint_id: 0,
            },
            ConnectedRouteV6 {
                table: "inet6.0".into(),
                ifindex: 10,
                host: global_self,
                prefix: PrefixV6::from_net(ipnet::Ipv6Net::new(global_self, 64).unwrap()),
                scope: 0,
                tunnel_endpoint_id: 0,
            },
        ],
        false,
    );
    let mut tx = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    let f_off = make_v6_mpls_frame(offlink_src);
    maybe_emit_mpls_ttl_exceeded(&f_off, 14, 18, 10, &fwd_dual, &mut tx);
    let req = tx.pending_tx_local.pop_front().expect("emits ICMPv6 TE");
    assert_eq!(&req.bytes[14 + 8..14 + 24], &global_self.octets());

    // 2. LL-only core link with lo0 global: must pick lo0 global, not fe80.
    let fwd_lo0 = base_fwd(
        vec![
            ConnectedRouteV6 {
                table: "inet6.0".into(),
                ifindex: 10,
                host: ll_self,
                prefix: PrefixV6::from_net(ipnet::Ipv6Net::new(ll_self, 64).unwrap()),
                scope: 0,
                tunnel_endpoint_id: 0,
            },
            ConnectedRouteV6 {
                table: "inet6.0".into(),
                ifindex: 1,
                host: lo0_self,
                prefix: PrefixV6::from_net(ipnet::Ipv6Net::new(lo0_self, 128).unwrap()),
                scope: 0,
                tunnel_endpoint_id: 0,
            },
        ],
        true,
    );
    maybe_emit_mpls_ttl_exceeded(&f_off, 14, 18, 10, &fwd_lo0, &mut tx);
    let req = tx.pending_tx_local.pop_front().expect("emits via lo0");
    assert_eq!(&req.bytes[14 + 8..14 + 24], &lo0_self.octets());

    // 3. LL-only link with NO global address: off-link declined, on-link allowed.
    let fwd_ll_only = base_fwd(
        vec![ConnectedRouteV6 {
            table: "inet6.0".into(),
            ifindex: 10,
            host: ll_self,
            prefix: PrefixV6::from_net(ipnet::Ipv6Net::new(ll_self, 64).unwrap()),
            scope: 0,
            tunnel_endpoint_id: 0,
        }],
        false,
    );
    maybe_emit_mpls_ttl_exceeded(&f_off, 14, 18, 10, &fwd_ll_only, &mut tx);
    assert!(tx.pending_tx_local.is_empty(), "must not emit LL-sourced TE off-link");
    assert_eq!(fwd_ll_only.mpls.stats.ttl_exceeded_icmp_tx.load(), 0);

    let f_on = make_v6_mpls_frame(onlink_src);
    maybe_emit_mpls_ttl_exceeded(&f_on, 14, 18, 10, &fwd_ll_only, &mut tx);
    let req = tx.pending_tx_local.pop_front().expect("on-link LL origin allowed");
    assert_eq!(&req.bytes[14 + 8..14 + 24], &ll_self.octets());
}

#[test]
fn mpls_ttl_exceeded_suppressed_and_unbuildable_spend_no_token_20430() {
    let mut fwd = ForwardingState::default();
    fwd.egress.insert(10, test_egress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]));
    fwd.connected_v4.push(ConnectedRouteV4 {
        table: "inet.0".into(),
        ifindex: 10,
        host: Ipv4Addr::new(10, 0, 1, 1),
        prefix: PrefixV4::from_net(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap()),
        tunnel_endpoint_id: 0,
    });
    let mk_v4 = |src: [u8; 4], dst: [u8; 4]| {
        let mut f = vec![0u8; 14 + 4 + 28];
        f[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        f[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        f[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
        f[14..18].copy_from_slice(&((100u32 << 12) | (1 << 8) | 1).to_be_bytes());
        f[18] = 0x45;
        f[20..22].copy_from_slice(&28u16.to_be_bytes());
        f[26] = 64;
        f[27] = 17;
        f[30..34].copy_from_slice(&src);
        f[34..38].copy_from_slice(&dst);
        f
    };
    let mut tx = crate::afxdp::worker::WorkerTxPipeline::empty_for_test();
    for _ in 0..256 {
        maybe_emit_mpls_ttl_exceeded(&mk_v4([192, 0, 2, 10], [10, 0, 1, 255]), 14, 18, 10, &fwd, &mut tx);
        maybe_emit_mpls_ttl_exceeded(&mk_v4([192, 0, 2, 10], [224, 0, 0, 1]), 14, 18, 10, &fwd, &mut tx);
    }
    assert!(tx.pending_tx_local.is_empty());
    maybe_emit_mpls_ttl_exceeded(&mk_v4([192, 0, 2, 10], [198, 51, 100, 5]), 14, 18, 10, &fwd, &mut tx);
    assert_eq!(tx.pending_tx_local.len(), 1, "suppressed packets must not exhaust rate-limit tokens");
}

#[test]
fn mpls_swap_unresolved_nexthop_triggers_budgeted_probe_and_forwards_after_learning_19973() {
    let nh_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2));
    let mut fwd = ForwardingState::default();
    fwd.ifindex_to_name.insert(20, "ge-0/0/2.0".to_string());
    let mut b = MplsLfibBuilder::new();
    b.add_enabled_interface(10, "ge-0/0/1.0".into());
    b.insert_route(
        100,
        MplsAction::Swap {
            paths: smallvec![MplsNexthop {
                egress_ifindex: 20,
                tx_ifindex: 20,
                vlan_id: 0,
                src_mac: [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01],
                dst_mac: [0u8; 6],
                next_hop_ip: Some(nh_ip),
                mtu: 1500,
                redundancy_group: 0,
                weight: 1,
                out_labels: smallvec![200],
                is_php: false,
            }],
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
            total_weight: 1,
        },
        vec![200],
        vec!["10.0.2.2".into()],
        vec!["ge-0/0/2.0".into()],
        String::new(),
        "static".into(),
    )
    .unwrap();
    fwd.mpls = Arc::new(b.build());
    fwd.has_mpls = true;

    let mut frame = vec![0u8; 14 + 4 + 28];
    frame[0..6].copy_from_slice(&[0x02, 0xaa, 0x00, 0x00, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0xbb, 0x00, 0x00, 0x00, 0x02]);
    frame[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
    frame[14..18].copy_from_slice(&((100u32 << 12) | (1 << 8) | 64).to_be_bytes());
    frame[18] = 0x45;
    frame[20..22].copy_from_slice(&28u16.to_be_bytes());
    frame[26] = 64;

    let dyn_neigh = Arc::new(ShardedNeighborMap::default());
    let mut probed_keys = Vec::new();
    let t0 = 10_000_000_000u64;

    // 1. Cold miss triggers ONE budgeted probe for (20, 10.0.2.2).
    let (out1, probed1) = stage_mpls_no_neighbor_probe_for_test(
        &frame,
        10,
        &fwd,
        &dyn_neigh,
        t0,
        |k| probed_keys.push(k),
    );
    assert!(matches!(out1, MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor)));
    assert!(probed1);
    assert_eq!(probed_keys, vec![(20, nh_ip)]);

    // 2. Immediate repeat within 500ms throttle window does NOT re-probe.
    let (out2, probed2) = stage_mpls_no_neighbor_probe_for_test(
        &frame,
        10,
        &fwd,
        &dyn_neigh,
        t0 + 100_000_000,
        |k| probed_keys.push(k),
    );
    assert!(matches!(out2, MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor)));
    assert!(!probed2, "repeat miss inside throttle window must not re-probe");
    assert_eq!(probed_keys.len(), 1);

    // 3. Link-down egress must NOT probe.
    let mut fwd_down = ForwardingState::default();
    fwd_down.ifindex_to_name.insert(20, "ge-0/0/2.0".to_string());
    fwd_down.egress_link_down.insert(20);
    fwd_down.mpls = Arc::clone(&fwd.mpls);
    fwd_down.has_mpls = true;
    let (_, probed_down) = stage_mpls_no_neighbor_probe_for_test(
        &frame,
        10,
        &fwd_down,
        &dyn_neigh,
        t0 + 1_000_000_000,
        |k| probed_keys.push(k),
    );
    assert!(!probed_down, "link-down MPLS egress must not probe");

    // 4. After neighbor reply populates dynamic_neighbors, label 100 forwards cleanly!
    dyn_neigh.insert(
        (20, nh_ip),
        NeighborEntry {
            mac: [0x02, 0xcc, 0x00, 0x00, 0x00, 0x22],
        },
    );
    let (out3, probed3) = stage_mpls_no_neighbor_probe_for_test(
        &frame,
        10,
        &fwd,
        &dyn_neigh,
        t0 + 1_500_000_000,
        |k| probed_keys.push(k),
    );
    assert!(!probed3);
    assert!(
        matches!(out3, MplsIngressOutcome::Transmit { egress_ifindex: 20, .. }),
        "learned neighbor must immediately restore MPLS swap forwarding: {out3:?}"
    );
}

#[test]
fn mpls_imposition_respects_unlabelled_more_specific_and_next_table_leak_20029() {
    use crate::mpls::MplsImpositionEntry;

    // 1. Labelled 0.0.0.0/0 (label 100) + unlabelled 10.9.0.0/16 via the SAME
    //    next hop 192.0.2.1 on egress 20: 10.9.1.1 must stay plain IPv4 (0x0800),
    //    while 10.8.1.1 must impose label 100 (0x8847).
    let nh_v4 = Ipv4Addr::new(192, 0, 2, 1);
    let mut fwd = ForwardingState::default();
    fwd.routes_v4.insert(
        "inet.0".to_string(),
        vec![
            RouteEntryV4 {
                prefix: PrefixV4::from_net(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 9, 0, 0), 16).unwrap()),
                next_hops: vec![RouteNextHopV4 {
                    next_hop: Some(nh_v4),
                    ifindex: 20,
                    logical_interface_id: 20,
                    tunnel_endpoint_id: 0,
                    link_down: false,
                    weight: 1,
                }],
                discard: false,
                reject: false,
                flags: 0,
                next_table: String::new(),
                preference: 5,
                mtu: 0,
                rule_priority: 0,
            },
            RouteEntryV4 {
                prefix: PrefixV4::from_net(ipnet::Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).unwrap()),
                next_hops: vec![RouteNextHopV4 {
                    next_hop: Some(nh_v4),
                    ifindex: 20,
                    logical_interface_id: 20,
                    tunnel_endpoint_id: 0,
                    link_down: false,
                    weight: 1,
                }],
                discard: false,
                reject: false,
                flags: 0,
                next_table: String::new(),
                preference: 5,
                mtu: 0,
                rule_priority: 0,
            },
        ],
    );
    // 2. Next-table leak from VRF blue (domain 7) into VRF red (domain 9),
    //    where red.inet.0 holds a labelled 10.50.0.0/16 route (label 500).
    fwd.has_routing_domains = true;
    fwd.ifindex_to_routing_domain.insert(11, 7);
    fwd.install_tables.insert(
        7,
        InstallTables {
            v4: Some("blue.inet.0".into()),
            v6: Some("blue.inet6.0".into()),
            h2: 7,
        },
    );
    fwd.install_tables.insert(
        9,
        InstallTables {
            v4: Some("red.inet.0".into()),
            v6: Some("red.inet6.0".into()),
            h2: 9,
        },
    );
    fwd.leak_rules_v4.insert(
        "blue.inet.0".to_string(),
        vec![LeakRuleV4 {
            prefix: PrefixV4::from_net(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 50, 0, 0), 16).unwrap()),
            next_table: "red.inet.0".into(),
            rule_priority: 100,
            post_table: false,
            incarnation: 1,
        }],
    );
    fwd.routes_v4.insert(
        "red.inet.0".to_string(),
        vec![RouteEntryV4 {
            prefix: PrefixV4::from_net(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 50, 0, 0), 16).unwrap()),
            next_hops: vec![RouteNextHopV4 {
                next_hop: Some(nh_v4),
                ifindex: 20,
                logical_interface_id: 20,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 5,
            mtu: 0,
            rule_priority: 0,
        }],
    );

    let mut b = MplsLfibBuilder::new();
    b.add_imposition_v4(
        0,
        Ipv4Addr::UNSPECIFIED,
        0,
        Some(nh_v4),
        20,
        MplsImpositionEntry {
            out_labels: smallvec![100],
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
        },
    );
    b.add_imposition_v4(
        9,
        Ipv4Addr::new(10, 50, 0, 0),
        16,
        Some(nh_v4),
        20,
        MplsImpositionEntry {
            out_labels: smallvec![500],
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
        },
    );
    fwd.mpls = Arc::new(b.build());
    fwd.has_mpls = true;

    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 20,
            tx_ifindex: 20,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(nh_v4)),
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    let build_v4_pkt = |dst: [u8; 4]| -> Vec<u8> {
        let mut p = vec![0u8; 64];
        p[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        p[14] = 0x45;
        p[16..18].copy_from_slice(&20u16.to_be_bytes());
        p[22] = 64;
        p[23] = 17;
        p[26..30].copy_from_slice(&[10, 1, 1, 1]);
        p[30..34].copy_from_slice(&dst);
        p
    };
    let meta_global = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        l3_offset: 14,
        ingress_ifindex: 10,
        ..Default::default()
    };

    // Unlabelled more-specific 10.9.1.1 must NOT inherit 0/0's label 100.
    let dst_unlabelled = IpAddr::V4(Ipv4Addr::new(10, 9, 1, 1));
    assert!(!decision_has_mpls_imposition(&decision, dst_unlabelled, 0, &fwd));
    let mut pkt_unlabelled = build_v4_pkt([10, 9, 1, 1]);
    assert_eq!(mpls_imposition_overhead_for_frame(&pkt_unlabelled, meta_global, &decision, &fwd), 0);
    let len_unlabelled = maybe_impose_mpls_on_built_frame(&mut pkt_unlabelled, 34, 14, meta_global, &decision, &fwd).unwrap();
    assert_eq!(len_unlabelled, 34);
    assert_eq!(u16::from_be_bytes([pkt_unlabelled[12], pkt_unlabelled[13]]), 0x0800);

    // Default-matched 10.8.1.1 MUST impose label 100 (0x8847).
    let dst_default = IpAddr::V4(Ipv4Addr::new(10, 8, 1, 1));
    assert!(decision_has_mpls_imposition(&decision, dst_default, 0, &fwd));
    let mut pkt_default = build_v4_pkt([10, 8, 1, 1]);
    assert_eq!(mpls_imposition_overhead_for_frame(&pkt_default, meta_global, &decision, &fwd), 4);
    let len_default = maybe_impose_mpls_on_built_frame(&mut pkt_default, 34, 14, meta_global, &decision, &fwd).unwrap();
    assert_eq!(len_default, 38);
    assert_eq!(u16::from_be_bytes([pkt_default[12], pkt_default[13]]), 0x8847);
    assert_eq!(u32::from_be_bytes([pkt_default[14], pkt_default[15], pkt_default[16], pkt_default[17]]) >> 12, 100);

    // Leaked VRF blue (ifindex 11 -> domain 7) -> VRF red (domain 9) MUST push label 500.
    let meta_blue = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        l3_offset: 14,
        ingress_ifindex: 11,
        ..Default::default()
    };
    let dst_leaked = IpAddr::V4(Ipv4Addr::new(10, 50, 1, 1));
    assert!(decision_has_mpls_imposition(&decision, dst_leaked, 7, &fwd));
    let mut pkt_leaked = build_v4_pkt([10, 50, 1, 1]);
    assert_eq!(mpls_imposition_overhead_for_frame(&pkt_leaked, meta_blue, &decision, &fwd), 4);
    let len_leaked = maybe_impose_mpls_on_built_frame(&mut pkt_leaked, 34, 14, meta_blue, &decision, &fwd).unwrap();
    assert_eq!(len_leaked, 38);
    assert_eq!(u16::from_be_bytes([pkt_leaked[12], pkt_leaked[13]]), 0x8847);
    assert_eq!(u32::from_be_bytes([pkt_leaked[14], pkt_leaked[15], pkt_leaked[16], pkt_leaked[17]]) >> 12, 500);
}
