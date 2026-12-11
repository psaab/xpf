//! #19229: Carrier-down static gateway fallback, link-aware gateway inference,
//! and LPM descent parity across IPv4 and IPv6.
//!
//! Pins all three mechanisms from #19229 plus HA/terminal/link-local guards:
//! 1. Explicit-gateway members honor `egress_link_down` in both `is_live` and
//!    `is_drivable` (even when a static/stale neighbor remains installed).
//! 2. `infer_connected_route_target_v4/v6` skips carrier-down connected
//!    interfaces so bare gateways can bind a live overlapping prefix or reach
//!    #12613 recursive resolution, while preserving #11322/#12398 bare IPv6
//!    link-local ambiguity refusal.
//! 3. `select_v4_route`/`select_v6_route` and `select_source_ifindex_v4/v6`
//!    skip non-terminal routes whose every member is carrier-down before
//!    pinning `matched_prefix_len`, allowing LPM fallback to less-specific
//!    covering routes while still stopping on carrier-UP `MissingNeighbor`,
//!    `Discard`, `Reject`, `NextTable`, and unresolved (`ifindex == 0`) routes.

use super::super::forwarding_build::*;
use super::super::test_fixtures::*;
use super::*;
use crate::{
    InterfaceAddressSnapshot, InterfaceSnapshot, NeighborSnapshot, RouteSnapshot, ZoneSnapshot,
};

fn addr(family: &str, address: &str) -> InterfaceAddressSnapshot {
    InterfaceAddressSnapshot {
        family: family.to_string(),
        address: address.to_string(),
        scope: 0,
        ..Default::default()
    }
}

fn iface(
    name: &str,
    linux_name: &str,
    ifindex: i32,
    mac: &str,
    link_up: Option<bool>,
    addresses: Vec<InterfaceAddressSnapshot>,
) -> InterfaceSnapshot {
    InterfaceSnapshot {
        name: name.to_string(),
        zone: "wan".to_string(),
        linux_name: linux_name.to_string(),
        ifindex,
        hardware_addr: mac.to_string(),
        link_up,
        addresses,
        ..Default::default()
    }
}

fn neigh(
    interface: &str,
    ifindex: i32,
    family: &str,
    ip: &str,
    mac: &str,
    state: &str,
) -> NeighborSnapshot {
    NeighborSnapshot {
        interface: interface.to_string(),
        ifindex,
        family: family.to_string(),
        ip: ip.to_string(),
        mac: mac.to_string(),
        state: state.to_string(),
        router: true,
        ..Default::default()
    }
}

fn route(
    table: &str,
    family: &str,
    destination: &str,
    next_hops: &[&str],
    preference: i32,
) -> RouteSnapshot {
    RouteSnapshot {
        table: table.to_string(),
        family: family.to_string(),
        destination: destination.to_string(),
        next_hops: next_hops.iter().map(|s| (*s).to_string()).collect(),
        preference,
        ..Default::default()
    }
}

fn two_uplink_snapshot(link_a_up: bool) -> ConfigSnapshot {
    ConfigSnapshot {
        zones: vec![ZoneSnapshot {
            name: "wan".to_string(),
            id: 1,
            ..Default::default()
        }],
        interfaces: vec![
            iface(
                "ge-0/0/1",
                "ge-0-0-1",
                11,
                "02:00:00:00:00:11",
                Some(link_a_up),
                vec![
                    addr("inet", "10.1.1.1/24"),
                    addr("inet6", "2001:db8:1::1/64"),
                ],
            ),
            iface(
                "ge-0/0/2",
                "ge-0-0-2",
                12,
                "02:00:00:00:00:12",
                Some(true),
                vec![
                    addr("inet", "10.2.2.1/24"),
                    addr("inet6", "2001:db8:2::1/64"),
                ],
            ),
        ],
        neighbors: vec![
            neigh(
                "ge-0-0-2",
                12,
                "inet",
                "10.2.2.254",
                "00:11:22:33:44:12",
                "reachable",
            ),
            neigh(
                "ge-0-0-2",
                12,
                "inet6",
                "2001:db8:2::254",
                "00:11:22:33:44:22",
                "reachable",
            ),
        ],
        ..Default::default()
    }
}

/// #19229 (a)+(f): `/16` (`/48` v6) explicit-gateway static on a carrier-down
/// interface A — both bare and interface-qualified, and both WITH a permanent
/// static neighbor on A and WITHOUT any neighbor on A — falls back to the
/// healthy `/0` default via interface B; snapshot rebuild with `link_up = true`
/// restores `/16` (`/48`) via A.
#[test]
fn carrier_down_static_gateway_falls_back_to_healthy_default_v4_v6_19229() {
    for (label, v4_nh, v6_nh, with_static_neighbor) in [
        ("bare_no_neigh", "10.1.1.254", "2001:db8:1::254", false),
        ("bare_static_neigh", "10.1.1.254", "2001:db8:1::254", true),
        (
            "qualified_no_neigh",
            "10.1.1.254@ge-0/0/1",
            "2001:db8:1::254@ge-0/0/1",
            false,
        ),
        (
            "qualified_static_neigh",
            "10.1.1.254@ge-0/0/1",
            "2001:db8:1::254@ge-0/0/1",
            true,
        ),
    ] {
        let mut down_snap = two_uplink_snapshot(false);
        if with_static_neighbor {
            down_snap.neighbors.push(neigh(
                "ge-0-0-1",
                11,
                "inet",
                "10.1.1.254",
                "00:11:22:33:44:11",
                "permanent",
            ));
            down_snap.neighbors.push(neigh(
                "ge-0-0-1",
                11,
                "inet6",
                "2001:db8:1::254",
                "00:11:22:33:44:21",
                "permanent",
            ));
        }
        down_snap.routes = vec![
            route("inet.0", "inet", "10.99.0.0/16", &[v4_nh], 5),
            route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
            route("inet6.0", "inet6", "2001:db8:99::/48", &[v6_nh], 5),
            route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
        ];

        let down_state = build_forwarding_state(&down_snap);
        assert!(down_state.egress_link_down.contains(&11));

        let v4 = lookup_forwarding_resolution_v4(
            &down_state,
            None,
            Ipv4Addr::new(10, 99, 1, 5),
            "inet.0",
            0,
            true,
            None,
        )
        .resolution;
        assert_eq!(
            (v4.disposition, v4.egress_ifindex, v4.next_hop),
            (
                ForwardingDisposition::ForwardCandidate,
                12,
                Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 254))),
            ),
            "{label}: IPv4 carrier-down /16 static must fall back to healthy /0 default via B"
        );

        let v6 = lookup_forwarding_resolution_v6(
            &down_state,
            None,
            "2001:db8:99::5".parse().unwrap(),
            "inet6.0",
            0,
            true,
            None,
        )
        .resolution;
        assert_eq!(
            (v6.disposition, v6.egress_ifindex, v6.next_hop),
            (
                ForwardingDisposition::ForwardCandidate,
                12,
                Some(IpAddr::V6("2001:db8:2::254".parse().unwrap())),
            ),
            "{label}: IPv6 carrier-down /48 static must fall back to healthy ::/0 default via B"
        );

        // Link-up recovery rebuild restores the /16 (/48) static on interface A.
        let mut up_snap = down_snap.clone();
        up_snap.interfaces[0].link_up = Some(true);
        let up_state = build_forwarding_state(&up_snap);
        assert!(!up_state.egress_link_down.contains(&11));

        let want_disp = if with_static_neighbor {
            ForwardingDisposition::ForwardCandidate
        } else {
            ForwardingDisposition::MissingNeighbor
        };
        let v4_up = lookup_forwarding_resolution_v4(
            &up_state,
            None,
            Ipv4Addr::new(10, 99, 1, 5),
            "inet.0",
            0,
            true,
            None,
        )
        .resolution;
        assert_eq!(
            (v4_up.disposition, v4_up.egress_ifindex, v4_up.next_hop),
            (
                want_disp,
                11,
                Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 254))),
            ),
            "{label}: IPv4 link-up must restore /16 static via A"
        );

        let v6_up = lookup_forwarding_resolution_v6(
            &up_state,
            None,
            "2001:db8:99::5".parse().unwrap(),
            "inet6.0",
            0,
            true,
            None,
        )
        .resolution;
        assert_eq!(
            (v6_up.disposition, v6_up.egress_ifindex, v6_up.next_hop),
            (
                want_disp,
                11,
                Some(IpAddr::V6("2001:db8:1::254".parse().unwrap())),
            ),
            "{label}: IPv6 link-up must restore /48 static via A"
        );
    }
}

/// #19229: carrier-down `/16` without a `/0` default still falls back to a
/// covering `/12` static (even when the `/12` does NOT cover A's gateway IP),
/// prefers a covering connected `/12` over `/0`, and resolves `NoRoute` when
/// no covering route exists at all.
#[test]
fn carrier_down_static_covering_prefix_and_sole_noroute_v4_v6_19229() {
    // (1) Bare gateway on dead A + covering /12 (/40) that does NOT cover A's gateway.
    let mut covering_snap = two_uplink_snapshot(false);
    covering_snap.routes = vec![
        route("inet.0", "inet", "10.99.0.0/16", &["10.1.1.254"], 5),
        route("inet.0", "inet", "10.96.0.0/12", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254"],
            5,
        ),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:98::/47",
            &["2001:db8:2::254"],
            5,
        ),
    ];
    let covering_state = build_forwarding_state(&covering_snap);
    let v4 = lookup_forwarding_resolution_v4(
        &covering_state,
        None,
        Ipv4Addr::new(10, 99, 1, 5),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v4.disposition, v4.egress_ifindex),
        (ForwardingDisposition::ForwardCandidate, 12),
        "v4: dead /16 bare static must fall back to covering /12 on B"
    );
    let v6 = lookup_forwarding_resolution_v6(
        &covering_state,
        None,
        "2001:db8:99::5".parse().unwrap(),
        "inet6.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v6.disposition, v6.egress_ifindex),
        (ForwardingDisposition::ForwardCandidate, 12),
        "v6: dead /48 bare static must fall back to covering /47 on B"
    );

    // (2) Dead /16 + covering connected /12 on interface C (13) + /0 on B (12) -> C wins.
    let mut conn_snap = two_uplink_snapshot(false);
    conn_snap.interfaces.push(iface(
        "ge-0/0/3",
        "ge-0-0-3",
        13,
        "02:00:00:00:00:13",
        Some(true),
        vec![
            addr("inet", "10.96.0.1/12"),
            addr("inet6", "2001:db8:98::1/47"),
        ],
    ));
    conn_snap.routes = vec![
        route(
            "inet.0",
            "inet",
            "10.99.0.0/16",
            &["10.1.1.254@ge-0/0/1"],
            5,
        ),
        route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254@ge-0/0/1"],
            5,
        ),
        route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
    ];
    let conn_state = build_forwarding_state(&conn_snap);
    let v4_conn = lookup_forwarding_resolution_v4(
        &conn_state,
        None,
        Ipv4Addr::new(10, 99, 1, 5),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v4_conn.disposition, v4_conn.egress_ifindex),
        (ForwardingDisposition::MissingNeighbor, 13),
        "v4: covering connected /12 must win over /0 after dead /16 is skipped"
    );
    let v6_conn = lookup_forwarding_resolution_v6(
        &conn_state,
        None,
        "2001:db8:99::5".parse().unwrap(),
        "inet6.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v6_conn.disposition, v6_conn.egress_ifindex),
        (ForwardingDisposition::MissingNeighbor, 13),
        "v6: covering connected /47 must win over ::/0 after dead /48 is skipped"
    );

    // (3) Sole carrier-down /16 with no covering route -> NoRoute (even with static neighbor).
    let mut sole_snap = two_uplink_snapshot(false);
    sole_snap.neighbors.push(neigh(
        "ge-0-0-1",
        11,
        "inet",
        "10.1.1.254",
        "00:11:22:33:44:11",
        "permanent",
    ));
    sole_snap.neighbors.push(neigh(
        "ge-0-0-1",
        11,
        "inet6",
        "2001:db8:1::254",
        "00:11:22:33:44:21",
        "permanent",
    ));
    sole_snap.routes = vec![
        route(
            "inet.0",
            "inet",
            "10.99.0.0/16",
            &["10.1.1.254@ge-0/0/1"],
            5,
        ),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254@ge-0/0/1"],
            5,
        ),
    ];
    let sole_state = build_forwarding_state(&sole_snap);
    let v4_sole = lookup_forwarding_resolution_v4(
        &sole_state,
        None,
        Ipv4Addr::new(10, 99, 1, 5),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v4_sole.disposition, v4_sole.egress_ifindex),
        (ForwardingDisposition::NoRoute, 0),
        "v4: sole carrier-down static with no fallback must return NoRoute"
    );
    let v6_sole = lookup_forwarding_resolution_v6(
        &sole_state,
        None,
        "2001:db8:99::5".parse().unwrap(),
        "inet6.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v6_sole.disposition, v6_sole.egress_ifindex),
        (ForwardingDisposition::NoRoute, 0),
        "v6: sole carrier-down static with no fallback must return NoRoute"
    );
}

/// #19229 (b): `/16` (`/48` v6) ECMP with one carrier-down gateway member
/// (carrying a permanent static neighbor!) and one carrier-up gateway member
/// selects ONLY the carrier-up member for all 64 flow hashes — both when the
/// UP member is neighbor-resolved and when the UP member is pending ARP/NDP.
#[test]
fn ecmp_carrier_down_gateway_member_yields_to_carrier_up_member_v4_v6_19229() {
    for up_has_neighbor in [true, false] {
        let mut snap = two_uplink_snapshot(false);
        if !up_has_neighbor {
            snap.neighbors.clear();
        }
        // Static permanent neighbors on carrier-down A must not keep A live or drivable.
        snap.neighbors.push(neigh(
            "ge-0-0-1",
            11,
            "inet",
            "10.1.1.254",
            "00:11:22:33:44:11",
            "permanent",
        ));
        snap.neighbors.push(neigh(
            "ge-0-0-1",
            11,
            "inet6",
            "2001:db8:1::254",
            "00:11:22:33:44:21",
            "permanent",
        ));
        snap.routes = vec![
            route(
                "inet.0",
                "inet",
                "10.99.0.0/16",
                &["10.1.1.254@ge-0/0/1", "10.2.2.254@ge-0/0/2"],
                5,
            ),
            route(
                "inet6.0",
                "inet6",
                "2001:db8:99::/48",
                &["2001:db8:1::254@ge-0/0/1", "2001:db8:2::254@ge-0/0/2"],
                5,
            ),
        ];
        let state = build_forwarding_state(&snap);
        let want_disp = if up_has_neighbor {
            ForwardingDisposition::ForwardCandidate
        } else {
            ForwardingDisposition::MissingNeighbor
        };

        for hash in 0u64..64 {
            let v4 = lookup_forwarding_resolution_v4(
                &state,
                None,
                Ipv4Addr::new(10, 99, 1, 5),
                "inet.0",
                0,
                true,
                Some(hash),
            )
            .resolution;
            assert_eq!(
                (v4.disposition, v4.egress_ifindex, v4.next_hop),
                (
                    want_disp,
                    12,
                    Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 254))),
                ),
                "v4 hash {hash} (up_has_neighbor={up_has_neighbor}): must pick only carrier-up B"
            );

            let v6 = lookup_forwarding_resolution_v6(
                &state,
                None,
                "2001:db8:99::5".parse().unwrap(),
                "inet6.0",
                0,
                true,
                Some(hash),
            )
            .resolution;
            assert_eq!(
                (v6.disposition, v6.egress_ifindex, v6.next_hop),
                (
                    want_disp,
                    12,
                    Some(IpAddr::V6("2001:db8:2::254".parse().unwrap())),
                ),
                "v6 hash {hash} (up_has_neighbor={up_has_neighbor}): must pick only carrier-up B"
            );
        }
    }
}

/// #19229 (c): `/16` (`/48` v6) on a carrier-UP link with `MissingNeighbor`
/// MUST stop LPM at `/16` (`/48`) so ARP/NDP resolves it — never silently
/// bypassing to a live `/0` default.
#[test]
fn carrier_up_missing_neighbor_stops_lpm_before_default_v4_v6_19229() {
    let mut snap = two_uplink_snapshot(true);
    snap.routes = vec![
        route("inet.0", "inet", "10.99.0.0/16", &["10.1.1.254"], 5),
        route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254"],
            5,
        ),
        route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
    ];
    let state = build_forwarding_state(&snap);

    let v4 = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(10, 99, 1, 5),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v4.disposition, v4.egress_ifindex, v4.next_hop),
        (
            ForwardingDisposition::MissingNeighbor,
            11,
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 254))),
        ),
        "v4: carrier-UP /16 with MissingNeighbor must stop LPM, not bypass to /0"
    );

    let v6 = lookup_forwarding_resolution_v6(
        &state,
        None,
        "2001:db8:99::5".parse().unwrap(),
        "inet6.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v6.disposition, v6.egress_ifindex, v6.next_hop),
        (
            ForwardingDisposition::MissingNeighbor,
            11,
            Some(IpAddr::V6("2001:db8:1::254".parse().unwrap())),
        ),
        "v6: carrier-UP /48 with MissingNeighbor must stop LPM, not bypass to ::/0"
    );
}

/// #19229 (d): `Discard`, `Reject`, and `NextTable` `/16` (`/48` v6) still stop
/// LPM; a carrier-down `/16` neither suppresses a same-prefix `Discard`/`Reject`
/// nor shadows a covering `NextTable` `/0`.
#[test]
fn terminal_and_next_table_routes_stop_lpm_v4_v6_19229() {
    // (1) Discard /16 stops LPM before live /0.
    let mut discard_snap = two_uplink_snapshot(false);
    discard_snap.routes = vec![
        RouteSnapshot {
            discard: true,
            ..route("inet.0", "inet", "10.99.0.0/16", &[], 5)
        },
        route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
        RouteSnapshot {
            discard: true,
            ..route("inet6.0", "inet6", "2001:db8:99::/48", &[], 5)
        },
        route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
    ];
    let discard_state = build_forwarding_state(&discard_snap);
    assert_eq!(
        lookup_forwarding_resolution_v4(
            &discard_state,
            None,
            Ipv4Addr::new(10, 99, 1, 5),
            "inet.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::DiscardRoute
    );
    assert_eq!(
        lookup_forwarding_resolution_v6(
            &discard_state,
            None,
            "2001:db8:99::5".parse().unwrap(),
            "inet6.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::DiscardRoute
    );

    // (2) Reject /16 stops LPM, and carrier-down pref-5 /16 does not suppress pref-200 reject.
    let mut reject_snap = two_uplink_snapshot(false);
    reject_snap.routes = vec![
        route(
            "inet.0",
            "inet",
            "10.99.0.0/16",
            &["10.1.1.254@ge-0/0/1"],
            5,
        ),
        RouteSnapshot {
            reject: true,
            ..route("inet.0", "inet", "10.99.0.0/16", &[], 200)
        },
        route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254@ge-0/0/1"],
            5,
        ),
        RouteSnapshot {
            reject: true,
            ..route("inet6.0", "inet6", "2001:db8:99::/48", &[], 200)
        },
        route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
    ];
    let reject_state = build_forwarding_state(&reject_snap);
    assert_eq!(
        lookup_forwarding_resolution_v4(
            &reject_state,
            None,
            Ipv4Addr::new(10, 99, 1, 5),
            "inet.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::RejectRoute
    );
    assert_eq!(
        lookup_forwarding_resolution_v6(
            &reject_state,
            None,
            "2001:db8:99::5".parse().unwrap(),
            "inet6.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::RejectRoute
    );

    // (3) NextTable /16 stops LPM (hands off to other.inet.0); carrier-down /16
    // does NOT shadow a covering NextTable /0.
    let mut nt_snap = two_uplink_snapshot(false);
    nt_snap.interfaces.push(iface(
        "ge-0/0/3",
        "ge-0-0-3",
        13,
        "02:00:00:00:00:13",
        Some(true),
        vec![
            addr("inet", "10.3.3.1/24"),
            addr("inet6", "2001:db8:3::1/64"),
        ],
    ));
    nt_snap.interfaces[2].routing_instance = "other".to_string();
    nt_snap.neighbors.push(neigh(
        "ge-0-0-3",
        13,
        "inet",
        "10.3.3.254",
        "00:11:22:33:44:13",
        "reachable",
    ));
    nt_snap.neighbors.push(neigh(
        "ge-0-0-3",
        13,
        "inet6",
        "2001:db8:3::254",
        "00:11:22:33:44:23",
        "reachable",
    ));
    nt_snap.routes = vec![
        // NextTable /16 for 10.98.0.0/16 stops LPM before /0 on B.
        RouteSnapshot {
            next_table: "other.inet.0".to_string(),
            next_table_route: true,
            ..route("inet.0", "inet", "10.98.0.0/16", &[], 5)
        },
        // Carrier-down /16 for 10.99.0.0/16 falls through to NextTable /0.
        route(
            "inet.0",
            "inet",
            "10.99.0.0/16",
            &["10.1.1.254@ge-0/0/1"],
            5,
        ),
        RouteSnapshot {
            next_table: "other.inet.0".to_string(),
            next_table_route: true,
            ..route("inet.0", "inet", "0.0.0.0/0", &[], 5)
        },
        route("other.inet.0", "inet", "0.0.0.0/0", &["10.3.3.254"], 5),
        RouteSnapshot {
            next_table: "other.inet6.0".to_string(),
            next_table_route: true,
            ..route("inet6.0", "inet6", "2001:db8:98::/48", &[], 5)
        },
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254@ge-0/0/1"],
            5,
        ),
        RouteSnapshot {
            next_table: "other.inet6.0".to_string(),
            next_table_route: true,
            ..route("inet6.0", "inet6", "::/0", &[], 5)
        },
        route("other.inet6.0", "inet6", "::/0", &["2001:db8:3::254"], 5),
    ];
    let nt_state = build_forwarding_state(&nt_snap);
    for (v4_ip, v6_ip) in [
        (Ipv4Addr::new(10, 98, 1, 5), "2001:db8:98::5"),
        (Ipv4Addr::new(10, 99, 1, 5), "2001:db8:99::5"),
    ] {
        let r4 = lookup_forwarding_resolution_v4(&nt_state, None, v4_ip, "inet.0", 0, true, None)
            .resolution;
        assert_eq!(
            (r4.disposition, r4.egress_ifindex),
            (ForwardingDisposition::ForwardCandidate, 13),
            "v4 {v4_ip}: must hand off to other.inet.0 (egress 13)"
        );
        let r6 = lookup_forwarding_resolution_v6(
            &nt_state,
            None,
            v6_ip.parse().unwrap(),
            "inet6.0",
            0,
            true,
            None,
        )
        .resolution;
        assert_eq!(
            (r6.disposition, r6.egress_ifindex),
            (ForwardingDisposition::ForwardCandidate, 13),
            "v6 {v6_ip}: must hand off to other.inet6.0 (egress 13)"
        );
    }
}

/// #19229 (e): `infer_connected_route_target_v4/v6` skips carrier-down
/// connected interfaces to reach (1) a recursive covering static (#12613),
/// (2) a live overlapping connected prefix, and (3) skips carrier-down
/// explicit interfaces during recursion — while preserving #11322/#12398
/// bare IPv6 link-local ambiguity refusal across up+down interfaces.
#[test]
fn gateway_inference_skips_carrier_down_and_preserves_v6_ll_ambiguity_19229() {
    // (1) Dead connected A + covering static 10.1.0.0/16 -> 10.2.2.254 (B)
    //     + dead explicit recursive static 10.1.1.0/24 -> 10.1.1.254@ge-0/0/1.
    //     Bare static 10.99.0.0/16 -> 10.1.1.254 must skip dead A, skip the
    //     dead explicit /24, and recursively resolve through 10.1.0.0/16 to B.
    let mut rec_snap = two_uplink_snapshot(false);
    rec_snap.routes = vec![
        route("inet.0", "inet", "10.99.0.0/16", &["10.1.1.254"], 5),
        route("inet.0", "inet", "10.1.1.0/24", &["10.1.1.254@ge-0/0/1"], 5),
        route("inet.0", "inet", "10.1.0.0/16", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254"],
            5,
        ),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:1::/64",
            &["2001:db8:1::254@ge-0/0/1"],
            5,
        ),
        route("inet6.0", "inet6", "2001:db8::/32", &["2001:db8:2::254"], 5),
    ];
    let rec_state = build_forwarding_state(&rec_snap);
    let v4_entry = rec_state
        .routes_v4
        .get("inet.0")
        .unwrap()
        .iter()
        .find(|r| r.prefix == PrefixV4::from_net("10.99.0.0/16".parse().unwrap()))
        .expect("v4 /16 route");
    assert_eq!(
        v4_entry
            .next_hops
            .iter()
            .map(|nh| (nh.next_hop, nh.ifindex))
            .collect::<Vec<_>>(),
        vec![(Some(Ipv4Addr::new(10, 2, 2, 254)), 12)],
        "v4: gateway inference must skip dead connected A and recurse to live B"
    );
    let v6_entry = rec_state
        .routes_v6
        .get("inet6.0")
        .unwrap()
        .iter()
        .find(|r| r.prefix == PrefixV6::from_net("2001:db8:99::/48".parse().unwrap()))
        .expect("v6 /48 route");
    assert_eq!(
        v6_entry
            .next_hops
            .iter()
            .map(|nh| (nh.next_hop, nh.ifindex))
            .collect::<Vec<_>>(),
        vec![(Some("2001:db8:2::254".parse().unwrap()), 12)],
        "v6: gateway inference must skip dead connected A and recurse to live B"
    );

    // (2) Overlapping connected prefixes: dead A (/24) + live B (/16).
    let mut overlap_snap = ConfigSnapshot {
        zones: vec![ZoneSnapshot {
            name: "wan".to_string(),
            id: 1,
            ..Default::default()
        }],
        interfaces: vec![
            iface(
                "ge-0/0/1",
                "ge-0-0-1",
                11,
                "02:00:00:00:00:11",
                Some(false),
                vec![
                    addr("inet", "10.1.1.1/24"),
                    addr("inet6", "2001:db8:1::1/64"),
                ],
            ),
            iface(
                "ge-0/0/2",
                "ge-0-0-2",
                12,
                "02:00:00:00:00:12",
                Some(true),
                vec![addr("inet", "10.1.0.1/16"), addr("inet6", "2001:db8::1/32")],
            ),
        ],
        routes: vec![
            route("inet.0", "inet", "10.99.0.0/16", &["10.1.1.254"], 5),
            route(
                "inet6.0",
                "inet6",
                "2001:db8:99::/48",
                &["2001:db8:1::254"],
                5,
            ),
        ],
        ..Default::default()
    };
    let overlap_state = build_forwarding_state(&overlap_snap);
    assert_eq!(
        overlap_state.routes_v4["inet.0"][0].next_hops[0].ifindex, 12,
        "v4: dead narrow connected /24 must yield to live overlapping /16"
    );
    assert_eq!(
        overlap_state.routes_v6["inet6.0"][0].next_hops[0].ifindex, 12,
        "v6: dead narrow connected /64 must yield to live overlapping /32"
    );

    // (3) IPv6 bare link-local ambiguity guard (#11322/#12398): two scope-0
    //     interfaces (A down, B up) + bare `fe80::254` + live `::/0` on B.
    //     Must NOT collapse `fe80::254` onto B and must NOT fail-open to `::/0`.
    overlap_snap.neighbors.push(neigh(
        "ge-0-0-2",
        12,
        "inet6",
        "2001:db8::254",
        "00:11:22:33:44:22",
        "reachable",
    ));
    overlap_snap.neighbors.push(neigh(
        "ge-0-0-2",
        12,
        "inet6",
        "fe80::254",
        "00:11:22:33:44:22",
        "reachable",
    ));
    overlap_snap.routes = vec![
        route("inet6.0", "inet6", "2001:db8:beef::/48", &["fe80::254"], 5),
        route("inet6.0", "inet6", "::/0", &["2001:db8::254"], 5),
    ];
    let ll_state = build_forwarding_state(&overlap_snap);
    let ll_entry = ll_state
        .routes_v6
        .get("inet6.0")
        .unwrap()
        .iter()
        .find(|r| r.prefix == PrefixV6::from_net("2001:db8:beef::/48".parse().unwrap()))
        .expect("v6 link-local route");
    assert_eq!(
        ll_entry.next_hops[0].ifindex, 0,
        "carrier-down on one interface must not collapse ambiguous bare fe80:: onto another link"
    );
    let ll_res = lookup_forwarding_resolution_v6(
        &ll_state,
        None,
        "2001:db8:beef::5".parse().unwrap(),
        "inet6.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        ll_res.disposition,
        ForwardingDisposition::NoRoute,
        "ambiguous bare link-local route must stay fail-closed (NoRoute), not fail-open to ::/0"
    );
}

/// #19229 (g): `select_source_ifindex_v4/v6` agrees with `select_v4_route` /
/// `select_v6_route` on carrier-down `/16` fallback, covering connected
/// precedence, mixed `[carrier-down, unresolved]` exclusion, keepalive-down
/// tunnel exclusion, sole carrier-down returning 0, and link-up recovery.
#[test]
fn select_source_ifindex_parity_on_carrier_down_v4_v6_19229() {
    let mut snap = two_uplink_snapshot(false);
    snap.routes = vec![
        route(
            "inet.0",
            "inet",
            "10.99.0.0/16",
            &["10.1.1.254@ge-0/0/1"],
            5,
        ),
        route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254@ge-0/0/1"],
            5,
        ),
        route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
    ];
    let down_state = build_forwarding_state(&snap);
    assert_eq!(
        select_source_ifindex_v4(&down_state, Ipv4Addr::new(10, 99, 1, 5), "inet.0"),
        12,
        "v4: select_source_ifindex must fall back to healthy B when /16 is carrier-down"
    );
    assert_eq!(
        select_source_ifindex_v6(&down_state, "2001:db8:99::5".parse().unwrap(), "inet6.0"),
        12,
        "v6: select_source_ifindex must fall back to healthy B when /48 is carrier-down"
    );

    // Covering connected /12 (/47) on C (13) wins over /0 after dead /16 (/48) is skipped.
    let mut conn_snap = snap.clone();
    conn_snap.interfaces.push(iface(
        "ge-0/0/3",
        "ge-0-0-3",
        13,
        "02:00:00:00:00:13",
        Some(true),
        vec![
            addr("inet", "10.96.0.1/12"),
            addr("inet6", "2001:db8:98::1/47"),
        ],
    ));
    let conn_state = build_forwarding_state(&conn_snap);
    assert_eq!(
        select_source_ifindex_v4(&conn_state, Ipv4Addr::new(10, 99, 1, 5), "inet.0"),
        13,
        "v4: covering connected /12 must beat /0 in select_source_ifindex"
    );
    assert_eq!(
        select_source_ifindex_v6(&conn_state, "2001:db8:99::5".parse().unwrap(), "inet6.0"),
        13,
        "v6: covering connected /47 must beat ::/0 in select_source_ifindex"
    );

    // Mixed [carrier-down A, unresolved @missing0] without /0 must NOT return dead A.
    let mut mixed_snap = two_uplink_snapshot(false);
    mixed_snap.routes = vec![
        route(
            "inet.0",
            "inet",
            "10.99.0.0/16",
            &["10.1.1.254@ge-0/0/1", "198.18.0.1@missing0"],
            5,
        ),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254@ge-0/0/1", "2001:db8:dead::1@missing0"],
            5,
        ),
    ];
    let mixed_state = build_forwarding_state(&mixed_snap);
    assert_eq!(
        select_source_ifindex_v4(&mixed_state, Ipv4Addr::new(10, 99, 1, 5), "inet.0"),
        0,
        "v4: mixed [carrier-down, unresolved] must not return dead ifindex"
    );
    assert_eq!(
        select_source_ifindex_v6(&mixed_state, "2001:db8:99::5".parse().unwrap(), "inet6.0"),
        0,
        "v6: mixed [carrier-down, unresolved] must not return dead ifindex"
    );

    // Keepalive-down tunnel /16 (/48) falls back to healthy /0 in select_source_ifindex.
    let mut tun_snap = native_gre_snapshot(true);
    tun_snap.tunnel_endpoints[0].link_up = Some(false);
    tun_snap.interfaces.push(iface(
        "ge-0/0/5",
        "ge-0-0-5",
        55,
        "02:00:00:00:00:55",
        Some(true),
        vec![
            addr("inet", "10.55.0.1/24"),
            addr("inet6", "2001:db8:55::1/64"),
        ],
    ));
    tun_snap.interfaces.last_mut().unwrap().routing_instance = "sfmix".to_string();
    tun_snap.routes.push(route(
        "sfmix.inet.0",
        "inet",
        "10.99.0.0/16",
        &["@gr-0/0/0.0"],
        5,
    ));
    tun_snap.routes.push(route(
        "sfmix.inet.0",
        "inet",
        "0.0.0.0/0",
        &["10.55.0.254"],
        250,
    ));
    tun_snap.routes.push(route(
        "sfmix.inet6.0",
        "inet6",
        "2001:db8:99::/48",
        &["@gr-0/0/0.0"],
        5,
    ));
    tun_snap.routes.push(route(
        "sfmix.inet6.0",
        "inet6",
        "::/0",
        &["2001:db8:55::254"],
        250,
    ));
    let tun_state = build_forwarding_state(&tun_snap);
    assert_eq!(
        select_source_ifindex_v4(&tun_state, Ipv4Addr::new(10, 99, 1, 5), "sfmix.inet.0"),
        55,
        "v4: keepalive-down tunnel must be skipped by select_source_ifindex"
    );
    assert_eq!(
        select_source_ifindex_v6(
            &tun_state,
            "2001:db8:99::5".parse().unwrap(),
            "sfmix.inet6.0"
        ),
        55,
        "v6: keepalive-down tunnel must be skipped by select_source_ifindex"
    );

    // Remove /0 defaults -> sole carrier-down static yields 0 (parity with NoRoute).
    let mut sole_snap = snap.clone();
    sole_snap
        .routes
        .retain(|r| r.destination != "0.0.0.0/0" && r.destination != "::/0");
    let sole_state = build_forwarding_state(&sole_snap);
    assert_eq!(
        select_source_ifindex_v4(&sole_state, Ipv4Addr::new(10, 99, 1, 5), "inet.0"),
        0,
        "v4: sole carrier-down static must yield source_ifindex 0"
    );
    assert_eq!(
        select_source_ifindex_v6(&sole_state, "2001:db8:99::5".parse().unwrap(), "inet6.0"),
        0,
        "v6: sole carrier-down static must yield source_ifindex 0"
    );

    // Link-up restores A (11).
    let mut up_snap = snap;
    up_snap.interfaces[0].link_up = Some(true);
    let up_state = build_forwarding_state(&up_snap);
    assert_eq!(
        select_source_ifindex_v4(&up_state, Ipv4Addr::new(10, 99, 1, 5), "inet.0"),
        11,
        "v4: link-up must restore source_ifindex A"
    );
    assert_eq!(
        select_source_ifindex_v6(&up_state, "2001:db8:99::5".parse().unwrap(), "inet6.0"),
        11,
        "v6: link-up must restore source_ifindex A"
    );
}

/// #19229 HA guard: on a split-RG standby node whose local RETH NIC lost
/// carrier (causing RG1 failover to the peer), `reth0.80` carries BOTH
/// `connected_rg_peer_owned = true` AND `link_up = Some(false)` with
/// `redundancy_group > 0`. It must NOT be placed in `egress_link_down`, so
/// v4 AND v6 routes via the peer-owned RETH still resolve to `reth0.80` ->
/// `HAInactive` -> `FabricRedirect` to the active peer. A standalone
/// (`redundancy_group == 0`) row marked `connected_rg_peer_owned = true`
/// with `link_up = Some(false)` MUST still enter `egress_link_down`.
#[test]
fn ha_peer_owned_reth_with_local_link_down_still_fabric_redirects_19229() {
    let mut snap = nat_snapshot_with_fabric();
    for iface in &mut snap.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = true;
            iface.link_up = Some(false);
        }
    }
    // Healthy local fallback interface + defaults so a misclassified peer-owned
    // RETH would wrongly fall back locally instead of crossing the fabric.
    snap.interfaces.push(iface(
        "ge-0/0/9",
        "ge-0-0-9",
        29,
        "02:00:00:00:00:29",
        Some(true),
        vec![
            addr("inet", "198.51.100.1/24"),
            addr("inet6", "2001:db8:100::1/64"),
        ],
    ));
    // Standalone (RG=0) interface with stale/defensive peer-owned bit and link_up=false.
    let mut rg0_down = iface(
        "ge-0/0/10",
        "ge-0-0-10",
        30,
        "02:00:00:00:00:30",
        Some(false),
        vec![addr("inet", "198.51.101.1/24")],
    );
    rg0_down.connected_rg_peer_owned = true;
    rg0_down.redundancy_group = 0;
    snap.interfaces.push(rg0_down);
    snap.neighbors.push(neigh(
        "ge-0-0-9",
        29,
        "inet",
        "198.51.100.254",
        "00:11:22:33:44:29",
        "reachable",
    ));
    snap.neighbors.push(neigh(
        "ge-0-0-9",
        29,
        "inet6",
        "2001:db8:100::254",
        "00:11:22:33:44:39",
        "reachable",
    ));
    snap.routes
        .push(route("inet.0", "inet", "10.99.0.0/16", &["172.16.80.1"], 5));
    snap.routes.push(route(
        "inet.0",
        "inet",
        "0.0.0.0/0",
        &["198.51.100.254"],
        250,
    ));
    snap.routes.push(route(
        "inet6.0",
        "inet6",
        "2001:db8:99::/48",
        &["2001:559:8585:80::1"],
        5,
    ));
    snap.routes.push(route(
        "inet6.0",
        "inet6",
        "::/0",
        &["2001:db8:100::254"],
        250,
    ));

    let state = build_forwarding_state(&snap);
    assert!(
        !state.egress_link_down.contains(&12),
        "peer-owned RG>0 RETH must not be marked locally carrier-down"
    );
    assert!(
        state.egress_link_down.contains(&30),
        "RG==0 interface must stay in egress_link_down even if connected_rg_peer_owned is set"
    );

    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        1,
        HAGroupRuntime {
            active: false,
            watchdog_timestamp: now_secs,
            lease: HAForwardingLease::Inactive,
        },
    )])));
    for dst in [
        IpAddr::V4(Ipv4Addr::new(10, 99, 1, 5)),
        IpAddr::V6("2001:db8:99::5".parse().unwrap()),
    ] {
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        assert_eq!(raw.egress_ifindex, 12, "{dst}: must resolve to reth0.80");
        let gated = enforce_ha_resolution(&state, &ha, raw);
        assert_eq!(gated.disposition, ForwardingDisposition::HAInactive);
        let redirected = redirect_via_fabric_if_needed(&state, gated, 24, None);
        assert_eq!(
            redirected.disposition,
            ForwardingDisposition::FabricRedirect,
            "{dst}: peer-owned RETH with local carrier drop must still fabric-redirect"
        );
    }
}

/// #19229 R1 Finding 1: a bare gateway on a carrier-down connected link must
/// NOT recurse through `0.0.0.0/0` / `::/0` WAN default and bypass covering
/// `discard` (e.g. RFC1918 blackhole), same-prefix `reject`, same-prefix
/// floating static backup, or covering connected prefixes.
#[test]
fn bare_gateway_on_carrier_down_link_does_not_recurse_into_default_v4_v6_19229() {
    // (a) Covering RFC1918 discard /12 (/47) + WAN /0 -> MUST DiscardRoute.
    let mut discard_snap = two_uplink_snapshot(false);
    discard_snap.routes = vec![
        route("inet.0", "inet", "10.99.0.0/16", &["10.1.1.254"], 5),
        RouteSnapshot {
            discard: true,
            ..route("inet.0", "inet", "10.96.0.0/12", &[], 5)
        },
        route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254"],
            5,
        ),
        RouteSnapshot {
            discard: true,
            ..route("inet6.0", "inet6", "2001:db8:98::/47", &[], 5)
        },
        route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
    ];
    let discard_state = build_forwarding_state(&discard_snap);
    assert_eq!(
        lookup_forwarding_resolution_v4(
            &discard_state,
            None,
            Ipv4Addr::new(10, 99, 1, 5),
            "inet.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::DiscardRoute,
        "v4: dead bare /16 must not recurse into /0 past covering /12 discard"
    );
    assert_eq!(
        lookup_forwarding_resolution_v6(
            &discard_state,
            None,
            "2001:db8:99::5".parse().unwrap(),
            "inet6.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::DiscardRoute,
        "v6: dead bare /48 must not recurse into ::/0 past covering /47 discard"
    );

    // (b) Same-prefix pref-200 reject + WAN /0 -> MUST RejectRoute.
    let mut reject_snap = two_uplink_snapshot(false);
    reject_snap.routes = vec![
        route("inet.0", "inet", "10.99.0.0/16", &["10.1.1.254"], 5),
        RouteSnapshot {
            reject: true,
            ..route("inet.0", "inet", "10.99.0.0/16", &[], 200)
        },
        route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254"],
            5,
        ),
        RouteSnapshot {
            reject: true,
            ..route("inet6.0", "inet6", "2001:db8:99::/48", &[], 200)
        },
        route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
    ];
    let reject_state = build_forwarding_state(&reject_snap);
    assert_eq!(
        lookup_forwarding_resolution_v4(
            &reject_state,
            None,
            Ipv4Addr::new(10, 99, 1, 5),
            "inet.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::RejectRoute,
        "v4: dead bare /16 must not recurse into /0 past same-prefix reject"
    );
    assert_eq!(
        lookup_forwarding_resolution_v6(
            &reject_state,
            None,
            "2001:db8:99::5".parse().unwrap(),
            "inet6.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::RejectRoute,
        "v6: dead bare /48 must not recurse into ::/0 past same-prefix reject"
    );

    // (c) Same-prefix floating backup on UP C (13) + WAN /0 on B (12) -> C wins.
    let mut float_snap = two_uplink_snapshot(false);
    float_snap.interfaces.push(iface(
        "ge-0/0/3",
        "ge-0-0-3",
        13,
        "02:00:00:00:00:13",
        Some(true),
        vec![
            addr("inet", "10.3.3.1/24"),
            addr("inet6", "2001:db8:3::1/64"),
        ],
    ));
    float_snap.neighbors.push(neigh(
        "ge-0-0-3",
        13,
        "inet",
        "10.3.3.254",
        "00:11:22:33:44:13",
        "reachable",
    ));
    float_snap.neighbors.push(neigh(
        "ge-0-0-3",
        13,
        "inet6",
        "2001:db8:3::254",
        "00:11:22:33:44:23",
        "reachable",
    ));
    float_snap.routes = vec![
        route("inet.0", "inet", "10.99.0.0/16", &["10.1.1.254"], 5),
        route("inet.0", "inet", "10.99.0.0/16", &["10.3.3.254"], 250),
        route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254"],
            5,
        ),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:3::254"],
            250,
        ),
        route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
    ];
    let float_state = build_forwarding_state(&float_snap);
    let v4_float = lookup_forwarding_resolution_v4(
        &float_state,
        None,
        Ipv4Addr::new(10, 99, 1, 5),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v4_float.disposition, v4_float.egress_ifindex),
        (ForwardingDisposition::ForwardCandidate, 13),
        "v4: dead bare /16 must fall to floating backup C, not recurse to WAN /0"
    );
    let v6_float = lookup_forwarding_resolution_v6(
        &float_state,
        None,
        "2001:db8:99::5".parse().unwrap(),
        "inet6.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v6_float.disposition, v6_float.egress_ifindex),
        (ForwardingDisposition::ForwardCandidate, 13),
        "v6: dead bare /48 must fall to floating backup C, not recurse to WAN ::/0"
    );
}

/// #19229 R1 Finding 2: a multi-hop recursive static whose intermediate hop
/// terminates on a carrier-down egress (bare or interface-qualified) retains
/// its link-down binding and falls back in LPM to a covering prefix, while a
/// discard-blocked intermediate hop stays unresolved (`ifindex == 0`, fail-closed).
#[test]
fn multihop_recursive_static_via_carrier_down_egress_falls_back_in_lpm_v4_v6_19229() {
    for (label, mid_v4, mid_v6) in [
        ("bare_mid", "10.1.1.254", "2001:db8:1::254"),
        (
            "qualified_mid",
            "10.1.1.254@ge-0/0/1",
            "2001:db8:1::254@ge-0/0/1",
        ),
    ] {
        let mut snap = two_uplink_snapshot(false);
        snap.routes = vec![
            route("inet.0", "inet", "10.99.0.0/16", &["10.50.0.1"], 5),
            route("inet.0", "inet", "10.50.0.0/24", &[mid_v4], 5),
            route("inet.0", "inet", "10.96.0.0/12", &["10.2.2.254"], 5),
            route(
                "inet6.0",
                "inet6",
                "2001:db8:99::/48",
                &["2001:db8:50::1"],
                5,
            ),
            route("inet6.0", "inet6", "2001:db8:50::/64", &[mid_v6], 5),
            route(
                "inet6.0",
                "inet6",
                "2001:db8:98::/47",
                &["2001:db8:2::254"],
                5,
            ),
        ];
        let state = build_forwarding_state(&snap);
        let v4_entry = state.routes_v4["inet.0"]
            .iter()
            .find(|r| r.prefix == PrefixV4::from_net("10.99.0.0/16".parse().unwrap()))
            .expect("v4 /16");
        assert!(
            v4_entry.all_next_hops_link_down(),
            "{label}: v4 multi-hop via dead egress must retain link-down binding"
        );
        let v4 = lookup_forwarding_resolution_v4(
            &state,
            None,
            Ipv4Addr::new(10, 99, 1, 5),
            "inet.0",
            0,
            true,
            None,
        )
        .resolution;
        assert_eq!(
            (v4.disposition, v4.egress_ifindex),
            (ForwardingDisposition::ForwardCandidate, 12),
            "{label}: v4 multi-hop dead static must LPM-fall-back to /12 on B"
        );

        let v6_entry = state.routes_v6["inet6.0"]
            .iter()
            .find(|r| r.prefix == PrefixV6::from_net("2001:db8:99::/48".parse().unwrap()))
            .expect("v6 /48");
        assert!(
            v6_entry.all_next_hops_link_down(),
            "{label}: v6 multi-hop via dead egress must retain link-down binding"
        );
        let v6 = lookup_forwarding_resolution_v6(
            &state,
            None,
            "2001:db8:99::5".parse().unwrap(),
            "inet6.0",
            0,
            true,
            None,
        )
        .resolution;
        assert_eq!(
            (v6.disposition, v6.egress_ifindex),
            (ForwardingDisposition::ForwardCandidate, 12),
            "{label}: v6 multi-hop dead static must LPM-fall-back to /47 on B"
        );
    }

    // Negative control: intermediate discard route keeps /16 unresolved (NoRoute, fail-closed).
    let mut disc_snap = two_uplink_snapshot(false);
    disc_snap.routes = vec![
        route("inet.0", "inet", "10.99.0.0/16", &["10.50.0.1"], 5),
        RouteSnapshot {
            discard: true,
            ..route("inet.0", "inet", "10.50.0.0/24", &[], 5)
        },
        route("inet.0", "inet", "10.96.0.0/12", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:50::1"],
            5,
        ),
        RouteSnapshot {
            discard: true,
            ..route("inet6.0", "inet6", "2001:db8:50::/64", &[], 5)
        },
        route(
            "inet6.0",
            "inet6",
            "2001:db8:98::/47",
            &["2001:db8:2::254"],
            5,
        ),
    ];
    let disc_state = build_forwarding_state(&disc_snap);
    assert_eq!(
        lookup_forwarding_resolution_v4(
            &disc_state,
            None,
            Ipv4Addr::new(10, 99, 1, 5),
            "inet.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::NoRoute,
        "v4: discard-blocked intermediate hop must remain fail-closed NoRoute"
    );
    assert_eq!(
        lookup_forwarding_resolution_v6(
            &disc_state,
            None,
            "2001:db8:99::5".parse().unwrap(),
            "inet6.0",
            0,
            true,
            None
        )
        .resolution
        .disposition,
        ForwardingDisposition::NoRoute,
        "v6: discard-blocked intermediate hop must remain fail-closed NoRoute"
    );
}

/// #19229 R1 Finding 3: `more_specific_route_than_connected` excludes
/// all-link-down routes so HA compensations agree with `select_v4/v6_route`.
#[test]
fn more_specific_route_than_connected_skips_linkdown_routes_v4_v6_19229() {
    let mut snap = two_uplink_snapshot(false);
    snap.routes = vec![
        route(
            "inet.0",
            "inet",
            "10.2.2.128/28",
            &["10.1.1.254@ge-0/0/1"],
            5,
        ),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:2::1:0/112",
            &["2001:db8:1::254@ge-0/0/1"],
            5,
        ),
    ];
    let down_state = build_forwarding_state(&snap);
    let dst4 = IpAddr::V4(Ipv4Addr::new(10, 2, 2, 130));
    let dst6 = IpAddr::V6("2001:db8:2::1:5".parse().unwrap());
    assert!(
        !more_specific_route_than_connected(&down_state, dst4, Some("inet.0")),
        "v4: all-link-down /28 inside connected /24 must not count as more-specific"
    );
    assert!(
        !more_specific_route_than_connected(&down_state, dst6, Some("inet6.0")),
        "v6: all-link-down /112 inside connected /64 must not count as more-specific"
    );

    snap.interfaces[0].link_up = Some(true);
    let up_state = build_forwarding_state(&snap);
    assert!(
        more_specific_route_than_connected(&up_state, dst4, Some("inet.0")),
        "v4: link-up /28 inside connected /24 must count as more-specific"
    );
    assert!(
        more_specific_route_than_connected(&up_state, dst6, Some("inet6.0")),
        "v6: link-up /112 inside connected /64 must count as more-specific"
    );
}

/// #19229 R1 Finding 4 (HPC): precomputing `link_down` and packing route flags
/// keeps zero bytes growth across all four FIB structs.
#[test]
fn route_struct_sizes_stay_packed_zero_growth_19229() {
    assert_eq!(std::mem::size_of::<RouteNextHopV4>(), 24);
    assert_eq!(std::mem::size_of::<RouteNextHopV6>(), 40);
    assert_eq!(std::mem::size_of::<RouteEntryV4>(), 80);
    assert_eq!(std::mem::size_of::<RouteEntryV6>(), 112);
}

/// #19229 R1 Finding 5: `route_entry_usable_v4/v6` requires a single member
/// that is BOTH not link-down AND permitted by `allow_tunnels`. A mixed
/// `[direct_down, tunnel_up]` row must be unusable when `allow_tunnels == false`
/// (and usable when `allow_tunnels == true`), and a source table whose only
/// matching route is all-link-down must defer to a post-table rib-group return.
#[test]
fn route_entry_usable_mixed_down_direct_and_up_tunnel_v4_v6_19229() {
    let mut snap = native_gre_snapshot(true);
    // Add a carrier-down direct interface in sfmix.
    let mut down_direct = iface(
        "ge-0/0/7",
        "ge-0-0-7",
        77,
        "02:00:00:00:00:77",
        Some(false),
        vec![
            addr("inet", "10.77.0.1/24"),
            addr("inet6", "2001:db8:77::1/64"),
        ],
    );
    down_direct.routing_instance = "sfmix".to_string();
    snap.interfaces.push(down_direct);
    // Target table `backup` with a live direct route for the destination.
    let mut backup_iface = iface(
        "ge-0/0/8",
        "ge-0-0-8",
        78,
        "02:00:00:00:00:78",
        Some(true),
        vec![
            addr("inet", "10.78.0.1/24"),
            addr("inet6", "2001:db8:78::1/64"),
        ],
    );
    backup_iface.routing_instance = "backup".to_string();
    snap.interfaces.push(backup_iface);
    snap.neighbors.push(neigh(
        "ge-0-0-8",
        78,
        "inet",
        "10.78.0.254",
        "00:11:22:33:44:78",
        "reachable",
    ));
    snap.neighbors.push(neigh(
        "ge-0-0-8",
        78,
        "inet6",
        "2001:db8:78::254",
        "00:11:22:33:44:88",
        "reachable",
    ));
    snap.routes.push(route(
        "sfmix.inet.0",
        "inet",
        "203.0.113.0/24",
        &["10.77.0.254@ge-0/0/7", "@gr-0/0/0.0"],
        5,
    ));
    snap.routes.push(route(
        "sfmix.inet6.0",
        "inet6",
        "2001:db8:113::/48",
        &["2001:db8:77::254@ge-0/0/7", "@gr-0/0/0.0"],
        5,
    ));
    // Deferred post-table rib-group return (priority 1500 in (1000, 2000)).
    snap.routes.push(RouteSnapshot {
        next_table: "backup.inet.0".to_string(),
        rule_priority: 1500,
        ..route("sfmix.inet.0", "inet", "203.0.113.0/24", &[], 5)
    });
    snap.routes.push(RouteSnapshot {
        next_table: "backup.inet6.0".to_string(),
        rule_priority: 1500,
        ..route("sfmix.inet6.0", "inet6", "2001:db8:113::/48", &[], 5)
    });
    snap.routes.push(route(
        "backup.inet.0",
        "inet",
        "203.0.113.0/24",
        &["10.78.0.254"],
        5,
    ));
    snap.routes.push(route(
        "backup.inet6.0",
        "inet6",
        "2001:db8:113::/48",
        &["2001:db8:78::254"],
        5,
    ));
    let state = build_forwarding_state(&snap);

    // With allow_tunnels == false: [direct_down, tunnel_up] has NO usable member,
    // so source table does NOT own the prefix and deferred return to backup (78) runs!
    let v4_notun = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(203, 0, 113, 5),
        "sfmix.inet.0",
        0,
        false,
        None,
    )
    .resolution;
    assert_eq!(
        (v4_notun.disposition, v4_notun.egress_ifindex),
        (ForwardingDisposition::ForwardCandidate, 78),
        "v4: [direct_down, tunnel_up] with allow_tunnels=false must defer to backup table"
    );
    let v6_notun = lookup_forwarding_resolution_v6(
        &state,
        None,
        "2001:db8:113::5".parse().unwrap(),
        "sfmix.inet6.0",
        0,
        false,
        None,
    )
    .resolution;
    assert_eq!(
        (v6_notun.disposition, v6_notun.egress_ifindex),
        (ForwardingDisposition::ForwardCandidate, 78),
        "v6: [direct_down, tunnel_up] with allow_tunnels=false must defer to backup table"
    );

    // Control: with allow_tunnels == true, the live tunnel member in sfmix wins.
    let v4_tun = lookup_forwarding_resolution_v4(
        &state,
        None,
        Ipv4Addr::new(203, 0, 113, 5),
        "sfmix.inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v4_tun.disposition, v4_tun.tunnel_endpoint_id),
        (ForwardingDisposition::ForwardCandidate, 1),
        "v4: allow_tunnels=true must still use live tunnel member"
    );
    let v6_tun = lookup_forwarding_resolution_v6(
        &state,
        None,
        "2001:db8:113::5".parse().unwrap(),
        "sfmix.inet6.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v6_tun.disposition, v6_tun.tunnel_endpoint_id),
        (ForwardingDisposition::ForwardCandidate, 1),
        "v6: allow_tunnels=true must still use live tunnel member"
    );
}

/// #19229 R1 Finding 7: `gre_transport_live_members_v4/v6` excludes carrier-down
/// explicit-gateway members (even with permanent neighbors) and descends LPM past
/// an all-link-down `/16` (`/48`) to a less-specific covering `/0` ECMP row.
#[test]
fn gre_transport_live_members_excludes_down_gateway_and_descends_lpm_v4_v6_19229() {
    let mut snap = two_uplink_snapshot(false);
    snap.interfaces.push(iface(
        "ge-0/0/3",
        "ge-0-0-3",
        13,
        "02:00:00:00:00:13",
        Some(true),
        vec![
            addr("inet", "10.3.3.1/24"),
            addr("inet6", "2001:db8:3::1/64"),
        ],
    ));
    snap.neighbors.push(neigh(
        "ge-0-0-1",
        11,
        "inet",
        "10.1.1.254",
        "00:11:22:33:44:11",
        "permanent",
    ));
    snap.neighbors.push(neigh(
        "ge-0-0-1",
        11,
        "inet6",
        "2001:db8:1::254",
        "00:11:22:33:44:21",
        "permanent",
    ));
    snap.neighbors.push(neigh(
        "ge-0-0-3",
        13,
        "inet",
        "10.3.3.254",
        "00:11:22:33:44:13",
        "reachable",
    ));
    snap.neighbors.push(neigh(
        "ge-0-0-3",
        13,
        "inet6",
        "2001:db8:3::254",
        "00:11:22:33:44:23",
        "reachable",
    ));
    snap.routes = vec![
        // Mixed ECMP /16: down A (static neigh) + up B -> only B.
        route(
            "inet.0",
            "inet",
            "10.98.0.0/16",
            &["10.1.1.254@ge-0/0/1", "10.2.2.254@ge-0/0/2"],
            5,
        ),
        // All-down /16 -> descends to /0 ECMP [B, C].
        route(
            "inet.0",
            "inet",
            "10.99.0.0/16",
            &["10.1.1.254@ge-0/0/1"],
            5,
        ),
        route(
            "inet.0",
            "inet",
            "0.0.0.0/0",
            &["10.2.2.254@ge-0/0/2", "10.3.3.254@ge-0/0/3"],
            5,
        ),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:98::/48",
            &["2001:db8:1::254@ge-0/0/1", "2001:db8:2::254@ge-0/0/2"],
            5,
        ),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254@ge-0/0/1"],
            5,
        ),
        route(
            "inet6.0",
            "inet6",
            "::/0",
            &["2001:db8:2::254@ge-0/0/2", "2001:db8:3::254@ge-0/0/3"],
            5,
        ),
    ];
    let state = build_forwarding_state(&snap);

    assert_eq!(
        gre::gre_transport_live_members_v4(&state, Ipv4Addr::new(10, 98, 1, 5), "inet.0"),
        vec![12],
        "v4 GRE transport must exclude carrier-down member with static neighbor"
    );
    assert_eq!(
        gre::gre_transport_live_members_v6(&state, "2001:db8:98::5".parse().unwrap(), "inet6.0"),
        vec![12],
        "v6 GRE transport must exclude carrier-down member with static neighbor"
    );
    assert_eq!(
        gre::gre_transport_live_members_v4(&state, Ipv4Addr::new(10, 99, 1, 5), "inet.0"),
        vec![12, 13],
        "v4 GRE transport must descend past all-link-down /16 to /0 ECMP"
    );
    assert_eq!(
        gre::gre_transport_live_members_v6(&state, "2001:db8:99::5".parse().unwrap(), "inet6.0"),
        vec![12, 13],
        "v6 GRE transport must descend past all-link-down /48 to ::/0 ECMP"
    );
}

/// #19229 R1 Finding 7: mixed `[carrier-down A, unresolved @missing0]` must
/// never capture carrier-down A as fallback (stays fail-closed `NoRoute`
/// before `/0`), and a same-prefix less-preferred drivable row supersedes a
/// non-drivable fallback to drive ARP/NDP (`MissingNeighbor`).
#[test]
fn select_route_fallback_filters_down_and_upgrades_to_drivable_tier_v4_v6_19229() {
    // (1) Mixed [down A (static neigh), @missing0] + live /0 -> fail-closed NoRoute.
    let mut snap = two_uplink_snapshot(false);
    snap.neighbors.push(neigh(
        "ge-0-0-1",
        11,
        "inet",
        "10.1.1.254",
        "00:11:22:33:44:11",
        "permanent",
    ));
    snap.neighbors.push(neigh(
        "ge-0-0-1",
        11,
        "inet6",
        "2001:db8:1::254",
        "00:11:22:33:44:21",
        "permanent",
    ));
    snap.routes = vec![
        route(
            "inet.0",
            "inet",
            "10.99.0.0/16",
            &["10.1.1.254@ge-0/0/1", "198.18.0.1@missing0"],
            5,
        ),
        route("inet.0", "inet", "0.0.0.0/0", &["10.2.2.254"], 5),
        route(
            "inet6.0",
            "inet6",
            "2001:db8:99::/48",
            &["2001:db8:1::254@ge-0/0/1", "2001:db8:dead::1@missing0"],
            5,
        ),
        route("inet6.0", "inet6", "::/0", &["2001:db8:2::254"], 5),
    ];
    let state = build_forwarding_state(&snap);
    for hash in 0u64..32 {
        let v4 = lookup_forwarding_resolution_v4(
            &state,
            None,
            Ipv4Addr::new(10, 99, 1, 5),
            "inet.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        assert_eq!(
            (v4.disposition, v4.egress_ifindex),
            (ForwardingDisposition::NoRoute, 0),
            "v4 hash {hash}: mixed [down, unresolved] must fail closed, never pick down A"
        );
        let v6 = lookup_forwarding_resolution_v6(
            &state,
            None,
            "2001:db8:99::5".parse().unwrap(),
            "inet6.0",
            0,
            true,
            Some(hash),
        )
        .resolution;
        assert_eq!(
            (v6.disposition, v6.egress_ifindex),
            (ForwardingDisposition::NoRoute, 0),
            "v6 hash {hash}: mixed [down, unresolved] must fail closed, never pick down A"
        );
    }

    // (2) Same-prefix pref-250 drivable tier (UP C, neighbor pending) supersedes
    //     pref-5 non-drivable fallback to drive ARP/NDP.
    snap.interfaces.push(iface(
        "ge-0/0/3",
        "ge-0-0-3",
        13,
        "02:00:00:00:00:13",
        Some(true),
        vec![
            addr("inet", "10.3.3.1/24"),
            addr("inet6", "2001:db8:3::1/64"),
        ],
    ));
    snap.routes.push(route(
        "inet.0",
        "inet",
        "10.99.0.0/16",
        &["10.3.3.254"],
        250,
    ));
    snap.routes.push(route(
        "inet6.0",
        "inet6",
        "2001:db8:99::/48",
        &["2001:db8:3::254"],
        250,
    ));
    let state2 = build_forwarding_state(&snap);
    let v4_up = lookup_forwarding_resolution_v4(
        &state2,
        None,
        Ipv4Addr::new(10, 99, 1, 5),
        "inet.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v4_up.disposition, v4_up.egress_ifindex),
        (ForwardingDisposition::MissingNeighbor, 13),
        "v4: same-prefix drivable backup must supersede non-drivable fallback"
    );
    let v6_up = lookup_forwarding_resolution_v6(
        &state2,
        None,
        "2001:db8:99::5".parse().unwrap(),
        "inet6.0",
        0,
        true,
        None,
    )
    .resolution;
    assert_eq!(
        (v6_up.disposition, v6_up.egress_ifindex),
        (ForwardingDisposition::MissingNeighbor, 13),
        "v6: same-prefix drivable backup must supersede non-drivable fallback"
    );
}

/// #19229 R1 Finding 6: `infer_connected_route_target_v4/v6` skips a
/// keepalive-down tunnel connected prefix and binds a live overlapping prefix.
#[test]
fn gateway_inference_skips_keepalive_down_tunnel_connected_v4_v6_19229() {
    let mut snap = native_gre_snapshot(true);
    snap.tunnel_endpoints[0].link_up = Some(false);
    // Give the keepalive-down tunnel interface narrow /24 (/64) subnets, and a
    // live interface in the same `sfmix` table overlapping /16 (/32) subnets.
    for iface in &mut snap.interfaces {
        if iface.name == "gr-0/0/0.0" {
            iface.addresses.push(addr("inet", "10.88.1.1/24"));
            iface.addresses.push(addr("inet6", "2001:db8:88::1/64"));
        }
    }
    let mut live_overlap = iface(
        "ge-0/0/6",
        "ge-0-0-6",
        66,
        "02:00:00:00:00:66",
        Some(true),
        vec![
            addr("inet", "10.88.0.1/16"),
            addr("inet6", "2001:db8::1/32"),
        ],
    );
    live_overlap.routing_instance = "sfmix".to_string();
    snap.interfaces.push(live_overlap);
    snap.routes.push(route(
        "sfmix.inet.0",
        "inet",
        "10.99.0.0/16",
        &["10.88.1.254"],
        5,
    ));
    snap.routes.push(route(
        "sfmix.inet6.0",
        "inet6",
        "2001:db8:99::/48",
        &["2001:db8:88::254"],
        5,
    ));
    let state = build_forwarding_state(&snap);
    let v4_route = state.routes_v4["sfmix.inet.0"]
        .iter()
        .find(|r| r.prefix == PrefixV4::from_net("10.99.0.0/16".parse().unwrap()))
        .expect("v4 route");
    assert_eq!(
        v4_route.next_hops[0].ifindex, 66,
        "v4: gateway inference must skip keepalive-down tunnel connected subnet"
    );
    let v6_route = state.routes_v6["sfmix.inet6.0"]
        .iter()
        .find(|r| r.prefix == PrefixV6::from_net("2001:db8:99::/48".parse().unwrap()))
        .expect("v6 route");
    assert_eq!(
        v6_route.next_hops[0].ifindex, 66,
        "v6: gateway inference must skip keepalive-down tunnel connected subnet"
    );
}
