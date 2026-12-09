use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// #19308: Management-VRF interfaces (fxp*, em*, fab*) live exclusively in
/// kernel table 999 (vrf-mgmt), never in default inet.0/inet6.0. Test BOTH
/// legacy pre-#19308 rows (`routing_instance: ""`, `routing_domain: 0`) AND
/// post-#19308 Go-stamped rows (`routing_instance: "mgmt"`,
/// `routing_domain: 999`), verifying:
/// - host IPs / connected subnets never leak into default `inet.0`/`inet6.0`,
/// - `ifindex_to_routing_instance` records `"mgmt"` while `has_routing_domains`
///   stays `false` and `ifindex_to_routing_domain` stays absent,
/// - legacy bare connected-route markers in `inet.0`/`inet6.0` are dropped
///   cleanly, and
/// - fabric links, `lo0`, and normal transit interfaces stay intact.
#[test]
fn mgmt_vrf_interfaces_do_not_shadow_default_inet0_or_local_delivery_19308() {
    for (label, mgmt_ri, mgmt_domain) in [
        ("legacy_unstamped", "", 0u32),
        (
            "go_stamped_mgmt_999",
            interfaces::MANAGEMENT_VRF_INSTANCE_NAME,
            interfaces::MANAGEMENT_VRF_ROUTING_DOMAIN,
        ),
    ] {
        let snapshot = ConfigSnapshot {
            zones: vec![crate::ZoneSnapshot {
                name: "wan".into(),
                id: 1,
                ..Default::default()
            }],
            interfaces: vec![
                crate::InterfaceSnapshot {
                    name: "fxp0.0".into(),
                    linux_name: "fxp0".into(),
                    ifindex: 2,
                    is_unit: Some(true),
                    routing_instance: mgmt_ri.into(),
                    routing_domain: mgmt_domain,
                    hardware_addr: "02:00:00:00:00:02".into(),
                    addresses: vec![
                        crate::InterfaceAddressSnapshot {
                            family: "inet".into(),
                            address: "192.168.1.10/24".into(),
                            scope: 0,
                            ..Default::default()
                        },
                        crate::InterfaceAddressSnapshot {
                            family: "inet6".into(),
                            address: "2001:db8:1::10/64".into(),
                            scope: 0,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                crate::InterfaceSnapshot {
                    name: "em0.0".into(),
                    linux_name: "em0".into(),
                    ifindex: 3,
                    is_unit: Some(true),
                    routing_instance: mgmt_ri.into(),
                    routing_domain: mgmt_domain,
                    hardware_addr: "02:00:00:00:00:03".into(),
                    addresses: vec![
                        crate::InterfaceAddressSnapshot {
                            family: "inet".into(),
                            address: "169.254.0.1/24".into(),
                            scope: 0,
                            ..Default::default()
                        },
                        crate::InterfaceAddressSnapshot {
                            family: "inet6".into(),
                            address: "fd00:10::1/64".into(),
                            scope: 0,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                crate::InterfaceSnapshot {
                    name: "fab0.0".into(),
                    linux_name: "fab0".into(),
                    ifindex: 31,
                    is_unit: Some(true),
                    routing_instance: mgmt_ri.into(),
                    routing_domain: mgmt_domain,
                    hardware_addr: "02:00:00:00:00:31".into(),
                    addresses: vec![
                        crate::InterfaceAddressSnapshot {
                            family: "inet".into(),
                            address: "10.99.1.1/30".into(),
                            scope: 0,
                            ..Default::default()
                        },
                        crate::InterfaceAddressSnapshot {
                            family: "inet6".into(),
                            address: "fd00:99::1/64".into(),
                            scope: 0,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                // Real transit WAN interface in default inet.0/inet6.0.
                crate::InterfaceSnapshot {
                    name: "ge-0/0/1.0".into(),
                    linux_name: "ge-0-0-1".into(),
                    zone: "wan".into(),
                    egress_zone: "wan".into(),
                    ifindex: 11,
                    is_unit: Some(true),
                    hardware_addr: "02:00:00:00:00:11".into(),
                    addresses: vec![
                        crate::InterfaceAddressSnapshot {
                            family: "inet".into(),
                            address: "10.10.0.1/24".into(),
                            scope: 0,
                            ..Default::default()
                        },
                        crate::InterfaceAddressSnapshot {
                            family: "inet6".into(),
                            address: "2001:db8:10::1/64".into(),
                            scope: 0,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                // Loopback lo0 MUST remain local in default inet.0/inet6.0.
                crate::InterfaceSnapshot {
                    name: "lo0.0".into(),
                    linux_name: "lo".into(),
                    ifindex: 1,
                    is_unit: Some(true),
                    addresses: vec![
                        crate::InterfaceAddressSnapshot {
                            family: "inet".into(),
                            address: "10.255.0.1/32".into(),
                            scope: 0,
                            ..Default::default()
                        },
                        crate::InterfaceAddressSnapshot {
                            family: "inet6".into(),
                            address: "2001:db8:255::1/128".into(),
                            scope: 0,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            ],
            fabrics: vec![crate::FabricSnapshot {
                name: "fab0".into(),
                parent_interface: "ge-0/0/0".into(),
                parent_linux_name: "ge-0-0-0".into(),
                parent_ifindex: 40,
                overlay_linux_name: "fab0".into(),
                overlay_ifindex: 31,
                peer_address: "10.99.1.2".into(),
                local_mac: "02:00:00:00:00:40".into(),
                peer_mac: "02:00:00:00:00:41".into(),
                up: true,
                ..Default::default()
            }],
            neighbors: vec![
                crate::NeighborSnapshot {
                    interface: "ge-0-0-1".into(),
                    ifindex: 11,
                    family: "inet".into(),
                    ip: "10.10.0.254".into(),
                    mac: "02:aa:bb:cc:dd:01".into(),
                    state: "reachable".into(),
                    ..Default::default()
                },
                crate::NeighborSnapshot {
                    interface: "ge-0-0-1".into(),
                    ifindex: 11,
                    family: "inet6".into(),
                    ip: "2001:db8:10::fe".into(),
                    mac: "02:aa:bb:cc:dd:02".into(),
                    state: "reachable".into(),
                    ..Default::default()
                },
            ],
            routes: vec![
                // Legacy/rolling-upgrade connected-route markers that an older Go
                // daemon emits for fxp0/em0/fab0 into inet.0/inet6.0 must be
                // dropped cleanly rather than failing with RouteEmptyNextHops or
                // shadowing transit routes.
                crate::RouteSnapshot {
                    table: "inet.0".into(),
                    family: "inet".into(),
                    destination: "192.168.1.0/24".into(),
                    ..Default::default()
                },
                crate::RouteSnapshot {
                    table: "inet6.0".into(),
                    family: "inet6".into(),
                    destination: "2001:db8:1::/64".into(),
                    ..Default::default()
                },
                crate::RouteSnapshot {
                    table: "inet.0".into(),
                    family: "inet".into(),
                    destination: "0.0.0.0/0".into(),
                    next_hops: vec!["10.10.0.254".into()],
                    preference: 5,
                    ..Default::default()
                },
                crate::RouteSnapshot {
                    table: "inet.0".into(),
                    family: "inet".into(),
                    destination: "192.168.1.0/24".into(),
                    next_hops: vec!["10.10.0.254".into()],
                    preference: 170,
                    ..Default::default()
                },
                crate::RouteSnapshot {
                    table: "inet6.0".into(),
                    family: "inet6".into(),
                    destination: "::/0".into(),
                    next_hops: vec!["2001:db8:10::fe".into()],
                    preference: 5,
                    ..Default::default()
                },
                crate::RouteSnapshot {
                    table: "inet6.0".into(),
                    family: "inet6".into(),
                    destination: "2001:db8:1::/64".into(),
                    next_hops: vec!["2001:db8:10::fe".into()],
                    preference: 170,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let state = build_forwarding_state(&snapshot);

        // Single-table deployments with fxp*/em*/fab* (including Go-stamped
        // routing_domain=999!) must NOT flip into multi-VRF mode.
        assert!(
            !state.has_routing_domains,
            "{label}: management-VRF rows must not enable has_routing_domains on a single-table node"
        );
        for mgmt_ifindex in [2, 3, 31] {
            assert_eq!(
                state
                    .ifindex_to_routing_instance
                    .get(&mgmt_ifindex)
                    .map(String::as_str),
                Some(interfaces::MANAGEMENT_VRF_INSTANCE_NAME),
                "{label}: management ifindex {mgmt_ifindex} must record reserved mgmt instance"
            );
            assert!(
                !state.ifindex_to_routing_domain.contains_key(&mgmt_ifindex),
                "{label}: management ifindex {mgmt_ifindex} must not populate ifindex_to_routing_domain"
            );
        }

        // Fabric cross-chassis redirect link must remain 100% intact.
        assert_eq!(state.fabrics.len(), 1, "{label}: fab0 link must stay installed");
        assert_eq!(state.fabrics[0].parent_ifindex, 40);

        // Transit IPv4 destinations overlapping fxp0/em0/fab0 subnets AND their own
        // host IPs must resolve ForwardCandidate via transit ge-0/0/1 (ifindex 11),
        // never LocalDelivery or Connected via fxp0/em0/fab0.
        for dst in [
            Ipv4Addr::new(192, 168, 1, 10), // fxp0 host IP
            Ipv4Addr::new(192, 168, 1, 50), // fxp0 subnet peer
            Ipv4Addr::new(169, 254, 0, 1),  // em0 host IP
            Ipv4Addr::new(169, 254, 0, 2),  // em0 subnet peer
            Ipv4Addr::new(10, 99, 1, 1),    // fab0 host IP
            Ipv4Addr::new(10, 99, 1, 2),    // fab0 subnet peer
        ] {
            let res = crate::afxdp::forwarding::lookup_forwarding_resolution_v4(
                &state, None, dst, "inet.0", 0, true, None,
            )
            .resolution;
            assert_eq!(
                res.disposition,
                ForwardingDisposition::ForwardCandidate,
                "{label}: inet.0 lookup for {dst} must forward via transit NIC, got {res:?}"
            );
            assert_eq!(
                res.egress_ifindex, 11,
                "{label}: inet.0 lookup for {dst} must egress ge-0/0/1 (11), not management interface: {res:?}"
            );
        }

        // Same for IPv6 in inet6.0.
        for dst in [
            "2001:db8:1::10".parse::<Ipv6Addr>().unwrap(),
            "2001:db8:1::50".parse::<Ipv6Addr>().unwrap(),
            "fd00:10::1".parse::<Ipv6Addr>().unwrap(),
            "fd00:10::2".parse::<Ipv6Addr>().unwrap(),
            "fd00:99::1".parse::<Ipv6Addr>().unwrap(),
            "fd00:99::2".parse::<Ipv6Addr>().unwrap(),
        ] {
            let res = crate::afxdp::forwarding::lookup_forwarding_resolution_v6(
                &state, None, dst, "inet6.0", 0, true, None,
            )
            .resolution;
            assert_eq!(
                res.disposition,
                ForwardingDisposition::ForwardCandidate,
                "{label}: inet6.0 lookup for {dst} must forward via transit NIC, got {res:?}"
            );
            assert_eq!(
                res.egress_ifindex, 11,
                "{label}: inet6.0 lookup for {dst} must egress ge-0/0/1 (11), not management interface: {res:?}"
            );
        }

        // Management host IPs must not pollute configured_iface_v4/v6 or domain-0
        // directed broadcasts.
        assert!(
            !state.owns_configured_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            "{label}: fxp0 IP must not block transit ARP learning via owns_configured_ip"
        );
        assert!(
            !state
                .connected_v4_directed_broadcasts
                .contains(&(0, Ipv4Addr::new(192, 168, 1, 255))),
            "{label}: fxp0 subnet broadcast must not populate domain-0 directed broadcasts"
        );

        // Controls: transit NIC and lo0 local delivery and connected routing stay intact.
        for (dst, want_ifindex) in [
            (Ipv4Addr::new(10, 10, 0, 1), 11),
            (Ipv4Addr::new(10, 255, 0, 1), 1),
        ] {
            let res = crate::afxdp::forwarding::lookup_forwarding_resolution_v4(
                &state, None, dst, "inet.0", 0, true, None,
            )
            .resolution;
            assert_eq!(res.disposition, ForwardingDisposition::LocalDelivery);
            assert_eq!(res.local_ifindex, want_ifindex);
        }
        let lo6 = crate::afxdp::forwarding::lookup_forwarding_resolution_v6(
            &state,
            None,
            "2001:db8:255::1".parse::<Ipv6Addr>().unwrap(),
            "inet6.0",
            0,
            true,
            None,
        )
        .resolution;
        assert_eq!(lo6.disposition, ForwardingDisposition::LocalDelivery);
        assert_eq!(lo6.local_ifindex, 1);
    }
}

/// #19308 Fold Cycle 1 Finding #2: only bare legacy connected-route markers
/// matching scope-0 non-host non-link-local management prefixes are dropped on
/// rolling upgrade. Corrupt non-connected empty-next-hop routes (nonzero
/// preference/mtu/rule_priority/cluster_terminal, `/32`, `/128`, link-local,
/// or non-universe scope) MUST still fail closed with `RouteEmptyNextHops`.
#[test]
fn mgmt_vrf_non_connected_empty_next_hop_routes_still_fail_closed_19308() {
    let base_ifaces = vec![crate::InterfaceSnapshot {
        name: "fxp0.0".into(),
        linux_name: "fxp0".into(),
        ifindex: 2,
        is_unit: Some(true),
        addresses: vec![
            crate::InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "192.168.1.10/24".into(),
                scope: 0,
                ..Default::default()
            },
            crate::InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "192.168.99.10/32".into(),
                scope: 0,
                ..Default::default()
            },
            crate::InterfaceAddressSnapshot {
                family: "inet6".into(),
                address: "2001:db8:1::10/64".into(),
                scope: 0,
                ..Default::default()
            },
            crate::InterfaceAddressSnapshot {
                family: "inet6".into(),
                address: "2001:db8:99::10/128".into(),
                scope: 0,
                ..Default::default()
            },
            crate::InterfaceAddressSnapshot {
                family: "inet6".into(),
                address: "fe80::10/64".into(),
                scope: 0,
                ..Default::default()
            },
        ],
        ..Default::default()
    }];

    let corrupt_routes = vec![
        (
            "v4_nonzero_preference",
            crate::RouteSnapshot {
                table: "inet.0".into(),
                family: "inet".into(),
                destination: "192.168.1.0/24".into(),
                preference: 5,
                ..Default::default()
            },
        ),
        (
            "v4_nonzero_mtu",
            crate::RouteSnapshot {
                table: "inet.0".into(),
                family: "inet".into(),
                destination: "192.168.1.0/24".into(),
                mtu: 1400,
                ..Default::default()
            },
        ),
        (
            "v4_host_32",
            crate::RouteSnapshot {
                table: "inet.0".into(),
                family: "inet".into(),
                destination: "192.168.99.10/32".into(),
                ..Default::default()
            },
        ),
        (
            "v6_nonzero_preference",
            crate::RouteSnapshot {
                table: "inet6.0".into(),
                family: "inet6".into(),
                destination: "2001:db8:1::/64".into(),
                preference: 5,
                ..Default::default()
            },
        ),
        (
            "v6_host_128",
            crate::RouteSnapshot {
                table: "inet6.0".into(),
                family: "inet6".into(),
                destination: "2001:db8:99::10/128".into(),
                ..Default::default()
            },
        ),
        (
            "v6_link_local",
            crate::RouteSnapshot {
                table: "inet6.0".into(),
                family: "inet6".into(),
                destination: "fe80::/64".into(),
                ..Default::default()
            },
        ),
    ];

    for (label, route) in corrupt_routes {
        let want_table = route.table.clone();
        let want_dst = route.destination.clone();
        let snapshot = ConfigSnapshot {
            interfaces: base_ifaces.clone(),
            routes: vec![route],
            ..Default::default()
        };
        let result = try_build_forwarding_state_with_policy_counters(
            &snapshot,
            &crate::policy::PolicyCounterStore::default(),
        );
        match result {
            Err(crate::policy::SnapshotIntegrityError::RouteEmptyNextHops {
                table,
                destination,
            }) => {
                assert_eq!(table, want_table, "{label}");
                assert_eq!(destination, want_dst, "{label}");
            }
            other => panic!(
                "{label}: corrupt empty-next-hop route must fail closed with RouteEmptyNextHops, got {other:?}"
            ),
        }
    }
}

/// #19308 Fold Cycle 1 Finding #3: on multi-VRF nodes (`has_routing_domains`),
/// management-VRF interfaces (`fxp*`/`em*`/`fab*`) must neither populate
/// `zone_routing_domain` with domain 0 nor poison a zone shared with a tenant
/// VRF into `ambiguous_fabric_zone_ids`.
#[test]
fn mgmt_vrf_interfaces_do_not_poison_multi_vrf_zone_routing_domain_19308() {
    const TENANT_DOMAIN: u32 = 100_042;
    const TRUST_ZONE_ID: u32 = 1;
    const MGMT_ZONE_ID: u32 = 2;

    let snapshot = ConfigSnapshot {
        zones: vec![
            crate::ZoneSnapshot {
                name: "trust".into(),
                id: TRUST_ZONE_ID,
                ..Default::default()
            },
            crate::ZoneSnapshot {
                name: "mgmt".into(),
                id: MGMT_ZONE_ID,
                ..Default::default()
            },
        ],
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/2.0".into(),
                linux_name: "ge-0-0-2".into(),
                zone: "trust".into(),
                egress_zone: "trust".into(),
                ifindex: 12,
                is_unit: Some(true),
                routing_instance: "tenant-a".into(),
                routing_domain: TENANT_DOMAIN,
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.20.0.1/24".into(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            // Management interface sharing the tenant zone "trust": must not
            // poison trust into ambiguous_fabric_zone_ids via unwrap_or(0).
            crate::InterfaceSnapshot {
                name: "fxp0.0".into(),
                linux_name: "fxp0".into(),
                zone: "trust".into(),
                egress_zone: "trust".into(),
                ifindex: 2,
                is_unit: Some(true),
                routing_instance: interfaces::MANAGEMENT_VRF_INSTANCE_NAME.into(),
                routing_domain: interfaces::MANAGEMENT_VRF_ROUTING_DOMAIN,
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "192.168.1.10/24".into(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
            // Fabric overlay in its own zone "mgmt": must not populate
            // zone_routing_domain[mgmt] with 0.
            crate::InterfaceSnapshot {
                name: "fab0.0".into(),
                linux_name: "fab0".into(),
                zone: "mgmt".into(),
                egress_zone: "mgmt".into(),
                ifindex: 31,
                is_unit: Some(true),
                routing_instance: interfaces::MANAGEMENT_VRF_INSTANCE_NAME.into(),
                routing_domain: interfaces::MANAGEMENT_VRF_ROUTING_DOMAIN,
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.99.1.1/30".into(),
                    scope: 0,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let state = build_forwarding_state(&snapshot);
    assert!(
        state.has_routing_domains,
        "tenant-a must enable has_routing_domains"
    );
    assert_eq!(
        state.zone_routing_domain.get(&TRUST_ZONE_ID).copied(),
        Some(TENANT_DOMAIN),
        "fxp0 in trust zone must not poison trust's tenant routing domain"
    );
    assert!(
        state.ambiguous_fabric_zone_ids.is_empty(),
        "management-VRF rows must not poison ambiguous_fabric_zone_ids: {:?}",
        state.ambiguous_fabric_zone_ids
    );
    assert!(
        !state.zone_routing_domain.contains_key(&MGMT_ZONE_ID),
        "management-only zone must not populate zone_routing_domain with 0"
    );
}

/// #19308: pin Rust's management-VRF constants against Go's SSOT in
/// `pkg/config/routinginstance_reserved_name_9622.go`.
#[test]
fn mgmt_vrf_constants_match_go_19308() {
    let go_src = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pkg/config/routinginstance_reserved_name_9622.go"
    ))
    .expect("read routinginstance_reserved_name_9622.go");

    let want_name = go_src
        .lines()
        .find_map(|l| l.trim().strip_prefix("const ManagementVRFInstanceName = "))
        .expect("ManagementVRFInstanceName const in Go")
        .trim()
        .trim_matches('"');
    assert_eq!(interfaces::MANAGEMENT_VRF_INSTANCE_NAME, want_name);

    let want_table: u32 = go_src
        .lines()
        .find_map(|l| l.trim().strip_prefix("const ManagementVRFTableID = "))
        .expect("ManagementVRFTableID const in Go")
        .trim()
        .parse()
        .expect("parse ManagementVRFTableID");
    assert_eq!(interfaces::MANAGEMENT_VRF_ROUTING_DOMAIN, want_table);
}
