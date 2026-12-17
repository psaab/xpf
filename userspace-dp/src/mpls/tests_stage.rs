use super::*;
use crate::mpls::{MplsImpositionEntry, MplsLfibBuilder, MplsTtlMode};
use smallvec::smallvec;

#[test]
fn mpls_native_vrf_imposition_uses_ingress_vrf_domain_not_global() {
    let mut forwarding = ForwardingState::default();
    forwarding.has_routing_domains = true;
    // Native VRF ingress interface ifindex 10 belongs to VRF domain 7.
    forwarding.ifindex_to_routing_domain.insert(10, 7);
    forwarding.install_tables.insert(
        7,
        InstallTables {
            v4: Some("vrf-blue.inet.0".into()),
            v6: Some("vrf-blue.inet6.0".into()),
            h2: 7,
        },
    );
    let mk_route = || RouteEntryV4 {
        prefix: PrefixV4::from_net(ipnet::Ipv4Net::new(Ipv4Addr::new(10, 50, 0, 0), 16).unwrap()),
        next_hops: vec![RouteNextHopV4 {
            next_hop: Some(Ipv4Addr::new(192, 0, 2, 1)),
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
    };
    forwarding.routes_v4.insert("inet.0".into(), vec![mk_route()]);
    forwarding.routes_v4.insert("vrf-blue.inet.0".into(), vec![mk_route()]);

    let mut b = MplsLfibBuilder::new();
    // Global domain 0 rule pushes label 9999; VRF domain 7 pushes [700, 701].
    b.add_imposition_v4(
        0,
        Ipv4Addr::new(10, 50, 0, 0),
        16,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
        20,
        MplsImpositionEntry {
            out_labels: smallvec![9999],
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
        },
    );
    b.add_imposition_v4(
        7,
        Ipv4Addr::new(10, 50, 0, 0),
        16,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
        20,
        MplsImpositionEntry {
            out_labels: smallvec![700, 701],
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
        },
    );
    forwarding.mpls = Arc::new(b.build());
    forwarding.has_mpls = forwarding.mpls.has_mpls;

    // Build a minimal Ethernet + IPv4 packet destined to 10.50.1.5.
    let mut pkt = vec![0u8; 64];
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt[14] = 0x45;
    pkt[16..18].copy_from_slice(&20u16.to_be_bytes());
    pkt[22] = 64; // TTL
    pkt[23] = 17; // UDP
    pkt[26..30].copy_from_slice(&[10, 1, 1, 1]);
    pkt[30..34].copy_from_slice(&[10, 50, 1, 5]);
    let frame_len = 34usize;

    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 20,
            tx_ifindex: 20,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: crate::nat::NatDecision::default(),
        // Native VRF interface: install_table_domain is 0 (no PBR override).
        install_table_domain: 0,
        install_table_check: 0,
    };

    let mut meta = ForwardPacketMeta::default();
    meta.ingress_ifindex = 10;
    meta.addr_family = libc::AF_INET as u8;
    meta.l3_offset = 14;

    assert_eq!(effective_imposition_domain(&decision, meta, &forwarding), 7);
    assert_eq!(
        mpls_imposition_overhead_for_frame(&pkt[..frame_len], meta, &decision, &forwarding),
        8,
        "VRF domain 7 pushes 2 labels (8 bytes), not global domain 0's 1 label"
    );

    let new_len = maybe_impose_mpls_on_built_frame(
        &mut pkt,
        frame_len,
        14,
        meta,
        &decision,
        &forwarding,
    )
    .expect("imposition succeeds");
    assert_eq!(new_len, frame_len + 8);
    assert_eq!(u16::from_be_bytes([pkt[12], pkt[13]]), 0x8847);
    let top = crate::mpls::MplsLabelWord::decode([pkt[14], pkt[15], pkt[16], pkt[17]]);
    let inner = crate::mpls::MplsLabelWord::decode([pkt[18], pkt[19], pkt[20], pkt[21]]);
    assert_eq!(top.label, 700);
    assert_eq!(inner.label, 701);

    // An interface NOT in domain 7 (e.g. ifindex 11 -> domain 0) resolves domain 0
    // and picks domain 0's 1-label rule (4 bytes), never leaking domain 7's rule.
    meta.ingress_ifindex = 11;
    assert_eq!(effective_imposition_domain(&decision, meta, &forwarding), 0);
    let mut pkt_g = vec![0u8; 64];
    pkt_g[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt_g[14] = 0x45;
    pkt_g[16..18].copy_from_slice(&20u16.to_be_bytes());
    pkt_g[22] = 64;
    pkt_g[26..30].copy_from_slice(&[10, 1, 1, 1]);
    pkt_g[30..34].copy_from_slice(&[10, 50, 1, 5]);
    assert_eq!(
        mpls_imposition_overhead_for_frame(&pkt_g[..frame_len], meta, &decision, &forwarding),
        4
    );

    // And when ONLY domain 7 has a rule (domain 0 empty), domain 0 matches nothing.
    let mut b_vrf_only = MplsLfibBuilder::new();
    b_vrf_only.add_imposition_v4(
        7,
        Ipv4Addr::new(10, 50, 0, 0),
        16,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
        20,
        MplsImpositionEntry {
            out_labels: smallvec![700],
            ttl_mode: MplsTtlMode::Uniform,
            exp_override: None,
        },
    );
    forwarding.mpls = Arc::new(b_vrf_only.build());
    assert_eq!(
        mpls_imposition_overhead_for_frame(&pkt_g[..frame_len], meta, &decision, &forwarding),
        0,
        "global domain 0 must never match VRF domain 7 imposition rule"
    );
    meta.ingress_ifindex = 10;
    assert_eq!(
        mpls_imposition_overhead_for_frame(&pkt_g[..frame_len], meta, &decision, &forwarding),
        4,
        "native VRF interface (domain 7, install_table_domain=0) must match VRF domain 7"
    );
}

#[test]
fn mpls_live_neighbor_replacement_and_withdrawal_without_lfib_rebuild_19666() {
    use crate::afxdp::forwarding_build::build_forwarding_state;
    use crate::mpls::MplsLabelWord;
    use crate::mpls::lfib::MplsDropReason;
    use crate::protocol::{
        ConfigSnapshot, InterfaceSnapshot, MplsConfigSnapshot, MplsLabelRouteSnapshot,
        NeighborSnapshot,
    };
    use std::collections::BTreeMap;

    let mac_a = [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x02];
    let nh_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    let snap = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0.0".into(),
                linux_name: "ge-0-0-0".into(),
                ifindex: 10,
                hardware_addr: "02:00:00:00:00:0a".into(),
                mtu: 1500,
                family_mpls: true,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/1.0".into(),
                linux_name: "ge-0-0-1".into(),
                ifindex: 11,
                hardware_addr: "02:00:00:00:00:0b".into(),
                mtu: 1500,
                family_mpls: true,
                ..Default::default()
            },
        ],
        neighbors: vec![NeighborSnapshot {
            ifindex: 11,
            ip: "10.0.0.2".into(),
            mac: "02:aa:00:00:00:01".into(),
            state: "permanent".into(),
            ..Default::default()
        }],
        mpls: Some(MplsConfigSnapshot {
            enabled_interfaces: vec!["ge-0/0/0.0".into(), "ge-0/0/1.0".into()],
            label_routes: vec![MplsLabelRouteSnapshot {
                in_label: 100,
                action: "swap".into(),
                out_labels: vec![200],
                next_hops: vec!["10.0.0.2".into()],
                egress_interfaces: vec!["ge-0/0/1.0".into()],
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut forwarding = build_forwarding_state(&snap);
    let original_lfib = Arc::clone(&forwarding.mpls);
    let dynamic = Arc::new(ShardedNeighborMap::new());
    dynamic.insert_permanent((11, nh_ip), NeighborEntry { mac: mac_a });
    let ha_state: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
    let batch_ha = BatchHaTable::from_map(&ha_state);

    // Build a minimal labeled IPv4 packet for label 100.
    let mut pkt = vec![0u8; 14 + 4 + 20];
    pkt[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]);
    pkt[6..12].copy_from_slice(&[0x02, 0x99, 0x00, 0x00, 0x00, 0x01]);
    pkt[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
    let word = MplsLabelWord {
        label: 100,
        tc: 0,
        bos: true,
        ttl: 64,
    };
    pkt[14..18].copy_from_slice(&word.encode());
    pkt[18] = 0x45;
    pkt[20..22].copy_from_slice(&20u16.to_be_bytes());
    pkt[26] = 64;

    let mut out = vec![0u8; 128];
    // 1. Initial forwarding uses MAC A.
    match process_mpls_ingress(&pkt, 10, &forwarding.mpls, &mut out, |nh| {
        resolve_live_mpls_path_mac(nh, &forwarding, &batch_ha, 10, &dynamic)
    }) {
        MplsIngressOutcome::Transmit { .. } => assert_eq!(&out[0..6], &mac_a),
        other => panic!("initial MPLS swap must transmit with MAC A, got {other:?}"),
    }

    // 2. Incremental neighbor replacement (A -> B) WITHOUT rebuilding LFIB Arc.
    forwarding
        .neighbors
        .insert((11, nh_ip), NeighborEntry { mac: mac_b });
    dynamic.insert_permanent((11, nh_ip), NeighborEntry { mac: mac_b });
    assert!(
        Arc::ptr_eq(&forwarding.mpls, &original_lfib),
        "LFIB Arc must not be rebuilt to observe incremental neighbor MAC replacement"
    );
    match process_mpls_ingress(&pkt, 10, &forwarding.mpls, &mut out, |nh| {
        resolve_live_mpls_path_mac(nh, &forwarding, &batch_ha, 10, &dynamic)
    }) {
        MplsIngressOutcome::Transmit { .. } => {
            assert_eq!(&out[0..6], &mac_b, "MPLS must immediately switch to MAC B");
        }
        other => panic!("replaced neighbor must transmit with MAC B, got {other:?}"),
    }

    // 3. Incremental withdrawal of a non-permanent neighbor WITHOUT rebuilding LFIB Arc
    //    must stop selecting the path (Drop(NoNeighbor)), never falling back to copied MAC A.
    let dynamic_withdrawn = Arc::new(ShardedNeighborMap::new());
    dynamic_withdrawn.insert((11, nh_ip), NeighborEntry { mac: mac_b });
    forwarding.neighbors.remove(&(11, nh_ip));
    dynamic_withdrawn.remove(&(11, nh_ip));
    assert!(Arc::ptr_eq(&forwarding.mpls, &original_lfib));
    assert_eq!(
        process_mpls_ingress(&pkt, 10, &forwarding.mpls, &mut out, |nh| {
            resolve_live_mpls_path_mac(nh, &forwarding, &batch_ha, 10, &dynamic_withdrawn)
        }),
        MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor),
        "withdrawn neighbor must not fall back to stale copied dst_mac"
    );
}

#[test]
fn mpls_wcmp_excludes_link_down_egress_and_restores_on_up_19667() {
    use crate::afxdp::forwarding_build::build_forwarding_state;
    use crate::mpls::MplsLabelWord;
    use crate::protocol::{
        ConfigSnapshot, InterfaceSnapshot, MplsConfigSnapshot, MplsLabelRouteSnapshot,
        NeighborSnapshot,
    };
    use std::collections::BTreeMap;

    let build_snap = |link11_up: bool| ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0.0".into(),
                linux_name: "ge-0-0-0".into(),
                ifindex: 10,
                hardware_addr: "02:00:00:00:00:0a".into(),
                mtu: 1500,
                family_mpls: true,
                link_up: Some(true),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/1.0".into(),
                linux_name: "ge-0-0-1".into(),
                ifindex: 11,
                hardware_addr: "02:00:00:00:00:0b".into(),
                mtu: 1500,
                family_mpls: true,
                link_up: Some(link11_up),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/2.0".into(),
                linux_name: "ge-0-0-2".into(),
                ifindex: 12,
                hardware_addr: "02:00:00:00:00:0c".into(),
                mtu: 1500,
                family_mpls: true,
                link_up: Some(true),
                ..Default::default()
            },
        ],
        neighbors: vec![
            NeighborSnapshot {
                ifindex: 11,
                ip: "10.0.0.2".into(),
                mac: "02:aa:00:00:00:11".into(),
                state: "permanent".into(),
                ..Default::default()
            },
            NeighborSnapshot {
                ifindex: 12,
                ip: "10.0.0.6".into(),
                mac: "02:bb:00:00:00:12".into(),
                state: "permanent".into(),
                ..Default::default()
            },
        ],
        mpls: Some(MplsConfigSnapshot {
            enabled_interfaces: vec![
                "ge-0/0/0.0".into(),
                "ge-0/0/1.0".into(),
                "ge-0/0/2.0".into(),
            ],
            label_routes: vec![MplsLabelRouteSnapshot {
                in_label: 100,
                action: "swap".into(),
                out_labels: vec![200],
                path_out_labels: vec![vec![201], vec![202]],
                next_hops: vec!["10.0.0.2".into(), "10.0.0.6".into()],
                next_hop_weights: vec![3, 1],
                egress_interfaces: vec!["ge-0/0/1.0".into(), "ge-0/0/2.0".into()],
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };

    let dynamic = Arc::new(ShardedNeighborMap::new());
    let ha_state: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
    let batch_ha = BatchHaTable::from_map(&ha_state);
    let run_flows = |fwd: &ForwardingState| -> (usize, usize) {
        let mut hit_11 = 0usize;
        let mut hit_12 = 0usize;
        let mut out = vec![0u8; 128];
        for i in 1u8..=64 {
            let mut pkt = vec![0u8; 14 + 4 + 20];
            pkt[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]);
            pkt[6..12].copy_from_slice(&[0x02, 0x99, 0x00, 0x00, 0x00, i]);
            pkt[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
            let word = MplsLabelWord {
                label: 100,
                tc: 0,
                bos: true,
                ttl: 64,
            };
            pkt[14..18].copy_from_slice(&word.encode());
            pkt[18] = 0x45;
            pkt[20..22].copy_from_slice(&20u16.to_be_bytes());
            pkt[26] = 64;
            pkt[30..34].copy_from_slice(&[10, 1, 0, i]);
            pkt[34..38].copy_from_slice(&[10, 2, 0, i]);
            match process_mpls_ingress(&pkt, 10, &fwd.mpls, &mut out, |nh| {
                resolve_live_mpls_path_mac(nh, fwd, &batch_ha, 10, &dynamic)
            }) {
                MplsIngressOutcome::Transmit {
                    egress_ifindex: 11 | 110,
                    ..
                } => hit_11 += 1,
                MplsIngressOutcome::Transmit {
                    egress_ifindex: 12, ..
                } => hit_12 += 1,
                other => panic!("unexpected MPLS outcome: {other:?}"),
            }
        }
        (hit_11, hit_12)
    };

    // 1. Both links up -> both weighted paths receive flows.
    let fwd_up = build_forwarding_state(&build_snap(true));
    let (up11, up12) = run_flows(&fwd_up);
    assert!(
        up11 > 0 && up12 > 0,
        "expected both up links selected, got ({up11}, {up12})"
    );

    // 2. Link 11 carrier down (permanent neighbor still present) -> ZERO selections on 11, ALL 64 on 12.
    let fwd_down = build_forwarding_state(&build_snap(false));
    assert!(fwd_down.egress_link_down.contains(&11));
    let (down11, down12) = run_flows(&fwd_down);
    assert_eq!(
        down11, 0,
        "carrier-down link 11 must receive zero WCMP selections"
    );
    assert_eq!(
        down12, 64,
        "healthy alternate link 12 must receive all 64 flows"
    );

    // 3. Link 11 carrier restored -> weighted selection resumes on 11.
    let fwd_back = build_forwarding_state(&build_snap(true));
    assert!(!fwd_back.egress_link_down.contains(&11));
    let (back11, back12) = run_flows(&fwd_back);
    assert!(
        back11 > 0 && back12 > 0,
        "expected link 11 restored in WCMP, got ({back11}, {back12})"
    );

    // 4. Verify single-evaluation HPC invariant (#19666/#19667): each candidate
    //    resolves at most once per packet (2 calls for 2-way WCMP, not 2*N+1 = 5).
    let resolve_calls = std::cell::Cell::new(0usize);
    let mut pkt1 = vec![0u8; 14 + 4 + 20];
    pkt1[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]);
    pkt1[6..12].copy_from_slice(&[0x02, 0x99, 0x00, 0x00, 0x00, 0x01]);
    pkt1[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
    pkt1[14..18].copy_from_slice(
        &MplsLabelWord {
            label: 100,
            tc: 0,
            bos: true,
            ttl: 64,
        }
        .encode(),
    );
    pkt1[18] = 0x45;
    pkt1[20..22].copy_from_slice(&20u16.to_be_bytes());
    pkt1[26] = 64;
    let mut out1 = vec![0u8; 128];
    let _ = process_mpls_ingress(&pkt1, 10, &fwd_back.mpls, &mut out1, |nh| {
        resolve_calls.set(resolve_calls.get() + 1);
        resolve_live_mpls_path_mac(nh, &fwd_back, &batch_ha, 10, &dynamic)
    });
    assert_eq!(
        resolve_calls.get(),
        2,
        "select_nexthop_resolved must evaluate each WCMP candidate at most once"
    );

    // 5. Parent physical tx_ifindex carrier-down excludes a VLAN subinterface path
    //    even when the subinterface row itself reports link_up = Some(true).
    let snap_vlan_parent_down = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0.0".into(),
                linux_name: "ge-0-0-0".into(),
                ifindex: 10,
                hardware_addr: "02:00:00:00:00:0a".into(),
                mtu: 1500,
                family_mpls: true,
                link_up: Some(true),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/1".into(),
                linux_name: "ge-0-0-1".into(),
                ifindex: 11,
                hardware_addr: "02:00:00:00:00:0b".into(),
                mtu: 1500,
                link_up: Some(false),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/1.100".into(),
                linux_name: "ge-0-0-1.100".into(),
                parent_linux_name: "ge-0-0-1".into(),
                ifindex: 110,
                parent_ifindex: 11,
                vlan_id: 100,
                hardware_addr: "02:00:00:00:00:0b".into(),
                mtu: 1500,
                family_mpls: true,
                link_up: Some(true),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/2.0".into(),
                linux_name: "ge-0-0-2".into(),
                ifindex: 12,
                hardware_addr: "02:00:00:00:00:0c".into(),
                mtu: 1500,
                family_mpls: true,
                link_up: Some(true),
                ..Default::default()
            },
        ],
        neighbors: vec![
            NeighborSnapshot {
                ifindex: 110,
                ip: "10.0.0.2".into(),
                mac: "02:aa:00:00:00:11".into(),
                state: "permanent".into(),
                ..Default::default()
            },
            NeighborSnapshot {
                ifindex: 12,
                ip: "10.0.0.6".into(),
                mac: "02:bb:00:00:00:12".into(),
                state: "permanent".into(),
                ..Default::default()
            },
        ],
        mpls: Some(MplsConfigSnapshot {
            enabled_interfaces: vec![
                "ge-0/0/0.0".into(),
                "ge-0/0/1.100".into(),
                "ge-0/0/2.0".into(),
            ],
            label_routes: vec![MplsLabelRouteSnapshot {
                in_label: 100,
                action: "swap".into(),
                out_labels: vec![200],
                path_out_labels: vec![vec![201], vec![202]],
                next_hops: vec!["10.0.0.2".into(), "10.0.0.6".into()],
                next_hop_weights: vec![3, 1],
                egress_interfaces: vec!["ge-0/0/1.100".into(), "ge-0/0/2.0".into()],
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    let fwd_parent_down = build_forwarding_state(&snap_vlan_parent_down);
    assert!(fwd_parent_down.egress_link_down.contains(&11));
    assert!(!fwd_parent_down.egress_link_down.contains(&110));
    let (p_sub, p_alt) = run_flows(&fwd_parent_down);
    assert_eq!(
        p_sub, 0,
        "VLAN subinterface on carrier-down parent tx_ifindex must be excluded"
    );
    assert_eq!(
        p_alt, 64,
        "healthy alternate link 12 must receive all 64 flows"
    );
}

#[test]
fn mpls_select_nexthop_overflow_resolves_once_without_stale_fallback_20732() {
    use crate::mpls::lfib::{MplsLfib, MplsNexthop};

    let make_paths = |n: usize| -> Vec<MplsNexthop> {
        (0..n)
            .map(|i| MplsNexthop {
                out_labels: smallvec::smallvec![1000 + i as u32],
                egress_ifindex: 100 + i as i32,
                tx_ifindex: 100 + i as i32,
                vlan_id: 0,
                next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8 + 1))),
                src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                dst_mac: [0x02, 0xaa, 0x00, 0x00, (i >> 8) as u8, (i & 0xff) as u8],
                mtu: 1500,
                weight: 1,
                is_php: false,
                redundancy_group: 0,
            })
            .collect()
    };

    // 1. Exactly 32 paths (inline cap) and 33 paths (overflow): counting callback
    //    must see EXACTLY ONE call per path, and bucket 32 of 33 selects path 32
    //    even if path 0 would fail on a hypothetical second call.
    for path_count in [32usize, 33usize] {
        let paths = make_paths(path_count);
        let mut calls = vec![0usize; path_count];
        let target_hash = (path_count - 1) as u32;
        let selected = MplsLfib::select_nexthop_resolved(&paths, target_hash, |nh| {
            let idx = (nh.egress_ifindex - 100) as usize;
            calls[idx] += 1;
            if idx == 0 && calls[idx] > 1 {
                return None;
            }
            Some(nh.dst_mac)
        })
        .expect("selection must succeed");
        assert_eq!(
            calls,
            vec![1usize; path_count],
            "#20732: select_nexthop_resolved must resolve each of {path_count} paths exactly once"
        );
        assert_eq!(
            selected.0.egress_ifindex,
            100 + (path_count - 1) as i32,
            "#20732: bucket {} of {path_count} must select path {} (never stale path 0 fallback)",
            path_count - 1,
            path_count - 1
        );
        assert_eq!(selected.1, paths[path_count - 1].dst_mac);
    }

    // 2. Controls: no-neighbor returns None; single-eligible path returns that path.
    let paths33 = make_paths(33);
    assert!(MplsLfib::select_nexthop_resolved(&paths33, 32, |_| None).is_none());
    let single = MplsLfib::select_nexthop_resolved(&paths33, 32, |nh| {
        (nh.egress_ifindex == 117).then_some(nh.dst_mac)
    })
    .expect("single eligible path");
    assert_eq!(single.0.egress_ifindex, 117);
}
