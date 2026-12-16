use super::forwarding_groups_stage::{
    ForwardingGroupMissOutcome, ForwardingGroupRewalkOutcome, account_forwarding_group_tx,
    apply_forwarding_groups_on_miss, rewalk_forwarding_groups_on_dpi_final,
};
use super::*;
use crate::forwarding_groups::policy::{
    FallbackAction, GroupSpec, MemberSpec, PolicySpec, ProgramSpec, TermSpec,
};
use crate::session::TunnelDiscriminator;
use std::net::{IpAddr, Ipv4Addr};

fn seed_two_uplink_forwarding_state_19647() -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    // Parent AF_XDP bind ifindex 6 with two tagged logical VLAN units:
    // VLAN 80 -> logical 20080 (reth0.80), VLAN 90 -> logical 20090 (reth0.90).
    forwarding.ingress_logical_ifindex.insert((6, 80), 20080);
    forwarding.ingress_logical_ifindex.insert((6, 90), 20090);
    forwarding
        .ifindex_to_config_name
        .insert(6, "reth0.0".to_string());
    forwarding
        .ifindex_to_config_name
        .insert(20080, "reth0.80".to_string());
    forwarding
        .ifindex_to_config_name
        .insert(20090, "reth0.90".to_string());

    // Three connected egress links:
    // - default FIB egress: ifindex 10, gw 198.51.100.1
    // - uplink 1 (VLAN 80 policy): ifindex 11, gw 198.51.101.1
    // - uplink 2 (VLAN 90 policy): ifindex 12, gw 198.51.102.1
    for (ifindex, subnet_third, gw_ip, mac_last) in [
        (10, 100u8, Ipv4Addr::new(198, 51, 100, 1), 0x10u8),
        (11, 101u8, Ipv4Addr::new(198, 51, 101, 1), 0x11u8),
        (12, 102u8, Ipv4Addr::new(198, 51, 102, 1), 0x12u8),
    ] {
        let local_ip = Ipv4Addr::new(198, 51, subnet_third, 2);
        forwarding.egress.insert(
            ifindex,
            EgressInterface {
                bind_ifindex: ifindex,
                vlan_id: 0,
                mtu: 1500,
                src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, mac_last],
                zone_id: 2,
                redundancy_group: 0,
                primary_v4: Some(local_ip),
                primary_v6: None,
            },
        );
        forwarding.connected_v4.push(ConnectedRouteV4 {
            prefix: PrefixV4::from_net(
                ipnet::Ipv4Net::new(Ipv4Addr::new(198, 51, subnet_third, 0), 24).unwrap(),
            ),
            host: local_ip,
            ifindex,
            tunnel_endpoint_id: 0,
            table: "inet.0".to_string(),
        });
        forwarding.neighbors.insert(
            (ifindex, IpAddr::V4(gw_ip)),
            NeighborEntry {
                mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, mac_last],
            },
        );
    }
    forwarding
}

fn default_fib_resolution_19647() -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 10,
        tx_ifindex: 10,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        neighbor_mac: Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10]),
        src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

#[test]
fn vlan_units_match_distinct_forwarding_policies_independently_of_parent_19647() {
    let forwarding = seed_two_uplink_forwarding_state_19647();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    // Attach P80 to reth0.80 (logical 20080 -> uplink 11) and P90 to reth0.90
    // (logical 20090 -> uplink 12). Parent ifindex 6 has no attached policy.
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![
            GroupSpec {
                name: "grp-80".to_string(),
                fallback: FallbackAction::Fib,
                gated: false,
                members: vec![MemberSpec {
                    id: 4,
                    name: "m80".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))),
                    egress_ifindex: 11,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                }],
            },
            GroupSpec {
                name: "grp-90".to_string(),
                fallback: FallbackAction::Fib,
                gated: false,
                members: vec![MemberSpec {
                    id: 5,
                    name: "m90".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 102, 1))),
                    egress_ifindex: 12,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                }],
            },
        ],
        policies: vec![
            PolicySpec {
                name: "pol-80".to_string(),
                ingress_ifindexes: vec![20080],
                terms: vec![TermSpec {
                    name: "t80".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![],
                    group_index: Some(0),
                }],
            },
            PolicySpec {
                name: "pol-90".to_string(),
                ingress_ifindexes: vec![20090],
                terms: vec![TermSpec {
                    name: "t90".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![],
                    group_index: Some(1),
                }],
            },
        ],
    });

    let flow = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        src_port: 44444,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    // 1. VLAN 80 on parent 6 resolves to logical 20080 -> must steer to uplink 11.
    let logical_80 = resolve_ingress_logical_ifindex(&forwarding, 6, 80).unwrap_or(6);
    assert_eq!(logical_80, 20080);
    let mut res80 = default_fib_resolution_19647();
    let (out80, _) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        logical_80,
        &flow,
        flow.dst_ip,
        flow.protocol,
        0,
        true,
        100,
        &mut res80,
    );
    assert_eq!(out80, ForwardingGroupMissOutcome::Continue);
    assert_eq!(
        res80.egress_ifindex, 11,
        "VLAN 80 logical ingress must select pol-80 -> uplink 11"
    );

    // 2. VLAN 90 on parent 6 resolves to logical 20090 -> must steer to uplink 12.
    let logical_90 = resolve_ingress_logical_ifindex(&forwarding, 6, 90).unwrap_or(6);
    assert_eq!(logical_90, 20090);
    let mut res90 = default_fib_resolution_19647();
    let (out90, _) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        logical_90,
        &flow,
        flow.dst_ip,
        flow.protocol,
        0,
        true,
        100,
        &mut res90,
    );
    assert_eq!(out90, ForwardingGroupMissOutcome::Continue);
    assert_eq!(
        res90.egress_ifindex, 12,
        "VLAN 90 logical ingress must select pol-90 -> uplink 12"
    );

    // 3. Untagged parent 6 (vlan 0) -> must keep ordinary FIB uplink 10.
    let logical_parent = resolve_ingress_logical_ifindex(&forwarding, 6, 0).unwrap_or(6);
    assert_eq!(logical_parent, 6);
    let mut res_parent = default_fib_resolution_19647();
    let (out_parent, _) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        logical_parent,
        &flow,
        flow.dst_ip,
        flow.protocol,
        0,
        true,
        100,
        &mut res_parent,
    );
    assert_eq!(out_parent, ForwardingGroupMissOutcome::Continue);
    assert_eq!(
        res_parent.egress_ifindex, 10,
        "untagged parent ingress must not match tagged VLAN policies"
    );

    // 4. Reverse direction: attach a policy ONLY to parent 6 -> VLAN 80 must NOT match it.
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "grp-parent".to_string(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![MemberSpec {
                id: 6,
                name: "mparent".to_string(),
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))),
                egress_ifindex: 11,
                weight: 100,
                live: true,
                eligible: true,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "pol-parent".to_string(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "tp".to_string(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });
    let mut res80_parent_only = default_fib_resolution_19647();
    apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        logical_80,
        &flow,
        flow.dst_ip,
        flow.protocol,
        0,
        true,
        100,
        &mut res80_parent_only,
    );
    assert_eq!(
        res80_parent_only.egress_ifindex, 10,
        "policy attached only to parent 6 must not over-match tagged VLAN 80"
    );
}

#[test]
fn interface_only_and_next_hop_plus_interface_members_enforce_selected_egress_19646() {
    let mut forwarding = seed_two_uplink_forwarding_state_19647();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    // Connected destination 203.0.113.50 has a neighbor on uplink 11 (MAC ..:11),
    // while the ordinary FIB resolution points to uplink 10.
    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));
    forwarding.neighbors.insert(
        (11, dst),
        NeighborEntry {
            mac: [0x02, 0xde, 0xad, 0xbe, 0xef, 0x11],
        },
    );
    // Also place a neighbor for 198.51.100.1 on uplink 11 (distinct MAC ..:bb)
    // even though the global connected route for 198.51.100.0/24 is on uplink 10.
    let contested_gw = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    forwarding.neighbors.insert(
        (11, contested_gw),
        NeighborEntry {
            mac: [0x02, 0xca, 0xfe, 0xba, 0xbe, 0xbb],
        },
    );

    let flow = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: dst,
        src_port: 50000,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    // 1. Interface-only member (next_hop: None, egress_ifindex: 11) must override
    //    conflicting FIB resolution (ifindex 10) and transmit via ifindex 11.
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "iface-only".to_string(),
            fallback: FallbackAction::Drop,
            gated: false,
            members: vec![MemberSpec {
                id: 4,
                name: "wan11".to_string(),
                next_hop: None,
                egress_ifindex: 11,
                weight: 100,
                live: true,
                eligible: true,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "pol".to_string(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t1".to_string(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });

    let mut res_iface_only = default_fib_resolution_19647();
    let (out, _) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow,
        dst,
        6,
        0,
        true,
        120,
        &mut res_iface_only,
    );
    assert_eq!(out, ForwardingGroupMissOutcome::Continue);
    assert_eq!(
        res_iface_only.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        res_iface_only.egress_ifindex, 11,
        "interface-only member must transmit on selected egress 11, not FIB 10"
    );
    assert_eq!(res_iface_only.tx_ifindex, 11);
    assert_eq!(
        res_iface_only.neighbor_mac,
        Some([0x02, 0xde, 0xad, 0xbe, 0xef, 0x11])
    );

    // 2. Interface-only member with unresolved neighbor must return MissingNeighbor
    //    on egress 11 (never silently keep FIB egress 10).
    let unresolved_dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    let mut res_missing = default_fib_resolution_19647();
    apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow,
        unresolved_dst,
        6,
        0,
        true,
        120,
        &mut res_missing,
    );
    assert_eq!(
        res_missing.disposition,
        ForwardingDisposition::MissingNeighbor,
        "unresolved destination on interface-only member must not silently keep FIB"
    );
    assert_eq!(res_missing.egress_ifindex, 11);
    assert_eq!(res_missing.next_hop, Some(unresolved_dst));

    // 3. Next-hop + interface member constrains gateway resolution to egress 11
    //    even though the global FIB routes 198.51.100.1 via egress 10.
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "nh-plus-iface".to_string(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![MemberSpec {
                id: 5,
                name: "wan11-gw".to_string(),
                next_hop: Some(contested_gw),
                egress_ifindex: 11,
                weight: 100,
                live: true,
                eligible: true,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "pol".to_string(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t1".to_string(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });
    let mut res_constrained = default_fib_resolution_19647();
    apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow,
        dst,
        6,
        0,
        true,
        120,
        &mut res_constrained,
    );
    assert_eq!(
        res_constrained.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        res_constrained.egress_ifindex, 11,
        "next-hop+interface member must constrain resolution to egress 11"
    );
    assert_eq!(
        res_constrained.neighbor_mac,
        Some([0x02, 0xca, 0xfe, 0xba, 0xbe, 0xbb])
    );

    // 4. Unresolvable interface member (marked non-live by handler) triggers fallback Drop.
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "drop-fallback".to_string(),
            fallback: FallbackAction::Drop,
            gated: false,
            members: vec![MemberSpec {
                id: 6,
                name: "dead-iface".to_string(),
                next_hop: None,
                egress_ifindex: 0,
                weight: 100,
                live: false,
                eligible: false,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "pol".to_string(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t1".to_string(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });
    let mut res_drop = default_fib_resolution_19647();
    let (out_drop, _) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow,
        dst,
        6,
        0,
        true,
        120,
        &mut res_drop,
    );
    assert_eq!(out_drop, ForwardingGroupMissOutcome::Drop);
}

#[test]
fn member_counters_account_only_forwarded_miss_and_hit_traffic_across_shards_19648() {
    let mut forwarding = seed_two_uplink_forwarding_state_19647();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));
    forwarding.neighbors.insert(
        (11, dst),
        NeighborEntry {
            mac: [0x02, 0xde, 0xad, 0xbe, 0xef, 0x11],
        },
    );

    let flow = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: dst,
        src_port: 51000,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    // 1. Unresolved next-hop gateway: selection succeeds, resolution returns
    //    MissingNeighbor (not forwarded) -> member counters MUST remain (0, 0).
    let unresolved_gw = IpAddr::V4(Ipv4Addr::new(198, 51, 101, 250));
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "g-unres".to_string(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![MemberSpec {
                id: 4,
                name: "unres-gw".to_string(),
                next_hop: Some(unresolved_gw),
                egress_ifindex: 11,
                weight: 100,
                live: true,
                eligible: true,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "p".to_string(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t".to_string(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });
    let mut res_unres = default_fib_resolution_19647();
    let (outcome_unres, dec_unres) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow,
        dst,
        6,
        0,
        true,
        512,
        &mut res_unres,
    );
    assert_eq!(outcome_unres, ForwardingGroupMissOutcome::Continue);
    assert_eq!(
        res_unres.disposition,
        ForwardingDisposition::MissingNeighbor
    );
    assert_eq!(dec_unres.member_id(), Some(4));
    // Not forwarded -> do NOT call account_forwarding_group_tx.
    let snap_unres = forwarding.forwarding_groups.stats_snapshot();
    let m4 = snap_unres.members.iter().find(|m| m.id == 4).unwrap();
    assert_eq!(
        (m4.pkts, m4.bytes),
        (0, 0),
        "unresolved gateway must add zero forwarded packets/bytes"
    );

    // 2. Resolved interface-only member (id 5): miss + N=10 subsequent hit
    //    packets forwarded across distinct worker shards must sum to exact
    //    (11, 11 * 150) bytes.
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "g-iface".to_string(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![MemberSpec {
                id: 5,
                name: "wan11".to_string(),
                next_hop: None,
                egress_ifindex: 11,
                weight: 100,
                live: true,
                eligible: true,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "p".to_string(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t".to_string(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });
    let mut res_ok = default_fib_resolution_19647();
    let (outcome_ok, dec_ok) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow,
        dst,
        6,
        0,
        true,
        150,
        &mut res_ok,
    );
    assert_eq!(outcome_ok, ForwardingGroupMissOutcome::Continue);
    assert_eq!(res_ok.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(dec_ok.member_id(), Some(5));

    // Persist pinned decision on SessionTable and verify hit-path lookup.
    let mut sessions = SessionTable::new();
    let _ = sessions.install_with_protocol_with_origin(
        flow.clone(),
        SessionDecision {
            resolution: res_ok,
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        crate::afxdp::testfx::test_metadata(),
        SessionOrigin::ForwardFlow,
        100,
        6,
        0,
    );
    sessions.set_fwd_group_decision(&flow, dec_ok.0);
    assert_eq!(sessions.fwd_group_decision_for(&flow), dec_ok.0);

    // Miss packet forwarded on worker 0 + 10 subsequent hit packets across workers 0..10.
    account_forwarding_group_tx(&forwarding, 0, dec_ok, 150);
    for hit_idx in 0..10usize {
        let pinned = crate::forwarding_groups::FwdDecision(sessions.fwd_group_decision_for(&flow));
        account_forwarding_group_tx(&forwarding, hit_idx, pinned, 150);
    }

    let snap_ok = forwarding.forwarding_groups.stats_snapshot();
    let m5 = snap_ok.members.iter().find(|m| m.id == 5).unwrap();
    assert_eq!(
        (m5.pkts, m5.bytes),
        (11, 11 * 150),
        "N+1 forwarded frames across miss and hits must add exact N+1 packets and bytes"
    );
}

#[test]
fn application_scoped_term_steers_only_matching_app_before_and_after_dpi_19645() {
    let forwarding = seed_two_uplink_forwarding_state_19647();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));

    const APP_TLS: u32 = 60001;
    const APP_HTTP: u32 = 60002;

    // Term 1 steers junos:TLS (60001) on TCP/443 to uplink 11 (member 4).
    // Term 2 steers everything else to uplink 12 (member 5).
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![
            GroupSpec {
                name: "tls-wan".to_string(),
                fallback: FallbackAction::Fib,
                gated: false,
                members: vec![MemberSpec {
                    id: 4,
                    name: "wan11".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))),
                    egress_ifindex: 11,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                }],
            },
            GroupSpec {
                name: "default-wan".to_string(),
                fallback: FallbackAction::Fib,
                gated: false,
                members: vec![MemberSpec {
                    id: 5,
                    name: "wan12".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 102, 1))),
                    egress_ifindex: 12,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                }],
            },
        ],
        policies: vec![PolicySpec {
            name: "app-policy".to_string(),
            ingress_ifindexes: vec![6],
            terms: vec![
                TermSpec {
                    name: "tls-only".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![6],
                    src_ports: vec![],
                    dst_ports: vec![crate::forwarding_groups::policy::PortRange {
                        min: 443,
                        max: 443,
                    }],
                    app_ids: vec![APP_TLS],
                    group_index: Some(0),
                },
                TermSpec {
                    name: "other".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![],
                    group_index: Some(1),
                },
            ],
        }],
    });

    let flow_tls = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: dst,
        src_port: 51001,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let flow_http = SessionKey {
        src_port: 51002,
        ..flow_tls.clone()
    };

    // Before DPI classification (app_id=0, app_final=false): BOTH flows sharing
    // TCP/443 must take the non-app default group (uplink 12, member 5) with
    // app_bound=false — the TLS-only term MUST NOT over-match unclassified traffic.
    let mut res_tls = default_fib_resolution_19647();
    let (_, dec_tls_p1) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_tls,
        dst,
        6,
        0,
        false,
        100,
        &mut res_tls,
    );
    assert_eq!(dec_tls_p1.member_id(), Some(5));
    assert!(!dec_tls_p1.app_bound());
    assert_eq!(res_tls.egress_ifindex, 12);

    let mut res_http = default_fib_resolution_19647();
    let (_, dec_http_p1) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_http,
        dst,
        6,
        0,
        false,
        100,
        &mut res_http,
    );
    assert_eq!(dec_http_p1.member_id(), Some(5));
    assert!(!dec_http_p1.app_bound());
    assert_eq!(res_http.egress_ifindex, 12);

    // After DPI finalizes flow_tls as junos:TLS (60001) -> re-steered to uplink 11 (member 4).
    let rw_tls = rewalk_forwarding_groups_on_dpi_final(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_tls,
        dst,
        6,
        APP_TLS,
        200,
        dec_tls_p1,
    );
    match rw_tls {
        ForwardingGroupRewalkOutcome::Resteered {
            decision,
            resolution,
        } => {
            assert_eq!(decision.member_id(), Some(4));
            assert!(decision.app_bound());
            assert_eq!(resolution.egress_ifindex, 11);
        }
        other => panic!("expected Resteered for matching app TLS, got {other:?}"),
    }

    // After DPI finalizes flow_http as junos:HTTP (60002) -> MUST stay on uplink 12 (member 5).
    let rw_http = rewalk_forwarding_groups_on_dpi_final(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_http,
        dst,
        6,
        APP_HTTP,
        200,
        dec_http_p1,
    );
    match rw_http {
        ForwardingGroupRewalkOutcome::Unchanged(decision) => {
            assert_eq!(decision.member_id(), Some(5));
            assert!(decision.app_bound());
        }
        other => panic!("non-matching app HTTP must stay on default member 5, got {other:?}"),
    }
}

#[test]
fn handler_install_rejects_unresolved_and_non_egress_members_19646() {
    use crate::protocol::{
        ControlResponse, ForwardingGroupMemberWire, ForwardingGroupWire,
        ForwardingGroupsInstallRequest, ForwardingPolicyTermWire, ForwardingPolicyWire,
    };

    let mut coordinator = crate::afxdp::Coordinator::new();
    coordinator.forwarding = seed_two_uplink_forwarding_state_19647();
    coordinator.forwarding.forwarding_groups = Arc::clone(&coordinator.forwarding_groups);
    // Register a non-egress interface (e.g. lo0.0 -> ifindex 1, absent from
    // forwarding.egress and tunnel_endpoint_by_ifindex) and a native tunnel
    // interface (gr-0/0/0.0 -> ifindex 50 -> tunnel_endpoint_id 7).
    coordinator
        .forwarding
        .ifindex_to_config_name
        .insert(1, "lo0.0".to_string());
    coordinator
        .forwarding
        .ifindex_to_config_name
        .insert(50, "gr-0/0/0.0".to_string());
    coordinator
        .forwarding
        .tunnel_endpoint_by_ifindex
        .insert(50, 7);
    coordinator.forwarding.tunnel_endpoints.insert(
        7,
        TunnelEndpoint {
            id: 7,
            logical_ifindex: 50,
            mtu: 1476,
            interface_label: "gr-0/0/0.0".to_string(),
            interface: "gr-0/0/0.0".to_string(),
            redundancy_group: 0,
            mode: "gre".to_string(),
            kind: TunnelKind::Gre,
            outer_family: libc::AF_INET,
            source: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            key: 0,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: "inet.0".to_string(),
            wg_listen_port: 0,
            wg_local_privkey: zeroize::Zeroizing::new([0u8; 32]),
            wg_peers: Vec::new(),
        },
    );

    let mut state = crate::server::state::ServerState {
        status: Default::default(),
        snapshot: None,
        afxdp: coordinator,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };

    let req = ForwardingGroupsInstallRequest {
        groups: vec![
            ForwardingGroupWire {
                name: "bad-only".to_string(),
                fallback_drop: true,
                gated: false,
                members: vec![
                    ForwardingGroupMemberWire {
                        id: 4,
                        name: "missing".to_string(),
                        next_hop: String::new(),
                        interface: "ge-0/0/99".to_string(),
                        weight: 100,
                        live: true,
                        eligible: true,
                        elig_tab: 0,
                        elig_bit: 0,
                    },
                    ForwardingGroupMemberWire {
                        id: 5,
                        name: "loopback-non-egress".to_string(),
                        next_hop: String::new(),
                        interface: "lo0.0".to_string(),
                        weight: 100,
                        live: true,
                        eligible: true,
                        elig_tab: 0,
                        elig_bit: 0,
                    },
                ],
            },
            ForwardingGroupWire {
                name: "tunnel-ok".to_string(),
                fallback_drop: true,
                gated: false,
                members: vec![ForwardingGroupMemberWire {
                    id: 6,
                    name: "gre0".to_string(),
                    next_hop: String::new(),
                    interface: "gr-0/0/0.0".to_string(),
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                }],
            },
        ],
        policies: vec![ForwardingPolicyWire {
            name: "p-egress".to_string(),
            interfaces: vec!["reth0.0".to_string()],
            terms: vec![
                ForwardingPolicyTermWire {
                    name: "t-bad".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec!["203.0.113.0/24".to_string()],
                    protocols: vec![6],
                    src_ports: vec![],
                    dst_ports: vec!["80".to_string()],
                    app_ids: vec![],
                    group_index: 0,
                },
                ForwardingPolicyTermWire {
                    name: "t-tun".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec!["203.0.113.0/24".to_string()],
                    protocols: vec![6],
                    src_ports: vec![],
                    dst_ports: vec!["443".to_string()],
                    app_ids: vec![],
                    group_index: 1,
                },
            ],
        }],
    };
    let mut resp = ControlResponse {
        ok: true,
        ..ControlResponse::default()
    };
    crate::server::install_forwarding_groups_for_test(&mut state, Some(&req), &mut resp);
    assert!(resp.ok, "install handler failed: {}", resp.error);

    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

    // Unresolved + non-egress (lo0.0) members must both be marked unusable so
    // fallback_drop executes instead of selecting a blackhole member.
    let flow_bad = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: dst,
        src_port: 40000,
        dst_port: 80,
        discriminator: TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let mut res_bad = default_fib_resolution_19647();
    let (out_bad, dec_bad) = apply_forwarding_groups_on_miss(
        &state.afxdp.forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_bad,
        dst,
        6,
        0,
        true,
        120,
        &mut res_bad,
    );
    assert_eq!(
        out_bad,
        ForwardingGroupMissOutcome::Drop,
        "unresolved and non-egress members must fail over to group fallback Drop"
    );
    assert_eq!(
        dec_bad.decision(),
        crate::forwarding_groups::policy::DECISION_USE_DROP
    );

    // Tunnel-backed member (gr-0/0/0.0 -> ifindex 50) must stay live and route
    // through resolve_member_egress -> tunnel endpoint 7.
    let flow_tun = SessionKey {
        dst_port: 443,
        ..flow_bad
    };
    let mut res_tun = default_fib_resolution_19647();
    let (out_tun, dec_tun) = apply_forwarding_groups_on_miss(
        &state.afxdp.forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_tun,
        dst,
        6,
        0,
        true,
        120,
        &mut res_tun,
    );
    assert_eq!(out_tun, ForwardingGroupMissOutcome::Continue);
    assert_eq!(dec_tun.member_id(), Some(6));
    assert_eq!(res_tun.tunnel_endpoint_id, 7);

    // Direct resolve_member_egress against a non-egress ifindex returns NoRoute.
    let no_egress = super::forwarding_groups_stage::resolve_member_egress(
        &state.afxdp.forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        1,
        None,
        dst,
    );
    assert_eq!(no_egress.disposition, ForwardingDisposition::NoRoute);
}

#[test]
fn late_dpi_drop_rewalk_and_l4_fallback_with_shared_propagation_19645() {
    let mut forwarding = seed_two_uplink_forwarding_state_19647();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));

    // Populate a static L4 app in app_catalog for TCP/8443 so when has_dpi=true
    // and L7 DPI finalizes with dpi_app_id=0, the L4 fallback resolves it.
    const APP_CUSTOM_L4: u16 = 55001;
    const APP_BLOCKED: u32 = 60099;
    forwarding.app_catalog = crate::policy::AppCatalog::from_snapshot(&[crate::AppCatalogEntry {
        app_id: APP_CUSTOM_L4,
        protocol: 6,
        dst_port_low: 8443,
        dst_port_high: 8443,
        src_port_low: 0,
        src_port_high: 0,
    }]);
    forwarding.has_dpi = true;

    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![
            // Group 0: fallback_drop with 0 live members (app-triggered drop).
            GroupSpec {
                name: "drop-app".to_string(),
                fallback: FallbackAction::Drop,
                gated: false,
                members: vec![],
            },
            // Group 1: L4-app matched uplink 11 (member 4).
            GroupSpec {
                name: "l4-wan".to_string(),
                fallback: FallbackAction::Fib,
                gated: false,
                members: vec![MemberSpec {
                    id: 4,
                    name: "wan11".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))),
                    egress_ifindex: 11,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                }],
            },
            // Group 2: default uplink 12 (member 5).
            GroupSpec {
                name: "default-wan".to_string(),
                fallback: FallbackAction::Fib,
                gated: false,
                members: vec![MemberSpec {
                    id: 5,
                    name: "wan12".to_string(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 102, 1))),
                    egress_ifindex: 12,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                }],
            },
        ],
        policies: vec![PolicySpec {
            name: "p-dpi".to_string(),
            ingress_ifindexes: vec![6],
            terms: vec![
                TermSpec {
                    name: "t-block".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![6],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![APP_BLOCKED],
                    group_index: Some(0),
                },
                TermSpec {
                    name: "t-l4".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![6],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![APP_CUSTOM_L4 as u32],
                    group_index: Some(1),
                },
                TermSpec {
                    name: "t-default".to_string(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![6],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![],
                    group_index: Some(2),
                },
            ],
        }],
    });

    let flow_drop = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 11)),
        dst_ip: dst,
        src_port: 41000,
        dst_port: 443,
        discriminator: TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let mut res_p1 = default_fib_resolution_19647();
    let (out_p1, dec_p1) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_drop,
        dst,
        6,
        0,
        false,
        100,
        &mut res_p1,
    );
    assert_eq!(out_p1, ForwardingGroupMissOutcome::Continue);
    assert_eq!(dec_p1.member_id(), Some(5));
    assert!(!dec_p1.app_bound());

    // Late DPI finalizes to APP_BLOCKED -> rewalk returns Drop(DECISION_USE_DROP).
    let rw_drop = rewalk_forwarding_groups_on_dpi_final(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_drop,
        dst,
        6,
        APP_BLOCKED,
        150,
        dec_p1,
    );
    match rw_drop {
        ForwardingGroupRewalkOutcome::Drop(dec) => {
            assert_eq!(
                dec.decision(),
                crate::forwarding_groups::policy::DECISION_USE_DROP
            );
        }
        other => panic!("expected late-DPI Drop outcome, got {other:?}"),
    }

    // L4 fallback when dpi_app_id == 0 under has_dpi == true:
    let flow_l4 = SessionKey {
        src_port: 41001,
        dst_port: 8443,
        ..flow_drop.clone()
    };
    let mut res_l4 = default_fib_resolution_19647();
    let (_, dec_l4_p1) = apply_forwarding_groups_on_miss(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_l4,
        dst,
        6,
        0,
        false,
        100,
        &mut res_l4,
    );
    let fallback_app_id = forwarding.app_catalog.lookup_admitted(
        flow_l4.protocol,
        flow_l4.src_port,
        flow_l4.dst_port,
        false,
        None,
    ) as u32;
    assert_eq!(fallback_app_id, APP_CUSTOM_L4 as u32);
    let rw_l4 = rewalk_forwarding_groups_on_dpi_final(
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        10,
        6,
        &flow_l4,
        dst,
        6,
        fallback_app_id,
        150,
        dec_l4_p1,
    );
    match rw_l4 {
        ForwardingGroupRewalkOutcome::Resteered {
            decision,
            resolution,
        } => {
            assert_eq!(decision.member_id(), Some(4));
            assert_eq!(resolution.egress_ifindex, 11);
        }
        other => panic!("expected L4 fallback Resteered to uplink 11, got {other:?}"),
    }

    // Shared side-table propagation across sibling workers (#19645/#19648).
    let shared = crate::afxdp::shared_ops::ShardedSharedSessions::new();
    shared.set_fwd_group_decision(&flow_l4, dec_l4_p1.0);
    assert_eq!(shared.fwd_group_decision(&flow_l4), dec_l4_p1.0);
    shared.remove_fwd_group_decision(&flow_l4);
    assert_eq!(shared.fwd_group_decision(&flow_l4), 0);
}

#[test]
fn flow_cache_hit_worker_id_sharding_and_poll_wiring_19648() {
    let forwarding = seed_two_uplink_forwarding_state_19647();
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "g-shard".to_string(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![MemberSpec {
                id: 7,
                name: "m7".to_string(),
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))),
                egress_ifindex: 11,
                weight: 100,
                live: true,
                eligible: true,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "p-shard".to_string(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t-shard".to_string(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });

    // Credit 1 packet per worker_id across all 16 distinct shards.
    let dec = crate::forwarding_groups::FwdDecision::pack(7, true);
    for worker_id in 0..16usize {
        account_forwarding_group_tx(&forwarding, worker_id, dec, 100 + worker_id as u64);
    }
    let snap = forwarding.forwarding_groups.stats_snapshot();
    let m7 = snap.members.iter().find(|m| m.id == 7).unwrap();
    let expected_bytes: u64 = (0..16u64).map(|w| 100 + w).sum();
    assert_eq!((m7.pkts, m7.bytes), (16, expected_bytes));

    // Pin critical poll_descriptor and flow_cache_hit pipeline hooks (#19645/#19647/#19648).
    let poll_src = include_str!("mod.rs");
    assert!(
        poll_src.contains(
            "&& resolution.disposition != ForwardingDisposition::LocalDelivery\n                            && worker_ctx.forwarding.forwarding_groups.is_configured()"
        ),
        "miss fast path must gate on forwarding_groups.is_configured() before app_catalog lookup (#19645)"
    );
    let dpi_stage_src = include_str!("dpi_stage.rs");
    assert!(
        poll_src.contains("dpi_stage::run_session_hit_dpi_and_fwd_groups(")
            && poll_src.contains("dpi_stage::run_session_miss_dpi_and_fwd_groups(")
            && dpi_stage_src.contains("ForwardingGroupRewalkOutcome::Drop(dec)")
            && dpi_stage_src.contains("DECISION_USE_DROP"),
        "hit/miss late-DPI Drop must tear down and guard against drop-pinned forwarding (#19645)"
    );
    let fc_hit_src = include_str!("flow_cache_hit.rs");
    let fg_stage_src = include_str!("forwarding_groups_stage.rs");
    assert!(
        fc_hit_src.contains("account_forwarding_group_cache_hit_tx(")
            && fc_hit_src.contains("cached.fwd_group_decision")
            && fg_stage_src.contains("worker_ctx.ident.worker_id as usize")
            && fg_stage_src.contains("cached_decision != 0")
            && fg_stage_src.contains("worker_ctx.forwarding.forwarding_groups.is_configured()"),
        "flow-cache hit TX accounting must use worker_id, cached fwd_group_decision, and is_configured() gate (#19648)"
    );
}
