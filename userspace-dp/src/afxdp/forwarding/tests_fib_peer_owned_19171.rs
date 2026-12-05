//! #19171 (the FIB-level fix): one cell per census reader whose behaviour
//! changes now that a peer-owned connected prefix stays in the transit FIB.
//! The census (docs/log/19171.md) traced every reader of `connected_v4/v6`;
//! these pin the readers that answer differently, end to end from a snapshot
//! carrying the `connected_rg_peer_owned` mark, so `populate_interfaces` (the
//! code that changed) is on every path.

use super::super::forwarding_build::*;
use super::super::test_fixtures::*;
use super::tests_split_rg_gateway_18517::{address, find_route_v4, find_route_v6, route, split_node_snapshot};
use super::*;
use crate::{InterfaceSnapshot, RouteSnapshot};

fn active_ha_runtime(now_secs: u64) -> HAGroupRuntime {
    HAGroupRuntime {
        active: true,
        watchdog_timestamp: now_secs,
        lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
    }
}

fn inactive_ha_runtime(now_secs: u64) -> HAGroupRuntime {
    HAGroupRuntime {
        active: false,
        watchdog_timestamp: now_secs,
        lease: HAForwardingLease::Inactive,
    }
}

/// Census row 2: equal-length transit rows in one table now break the tie to
/// the LOWEST ifindex (the #17053 canonical rule), not snapshot order. Two
/// non-peer-owned units carry 10.0.61.0/24; the one listed second has the
/// lower ifindex and must win.
#[test]
fn equal_length_transit_rows_answer_the_lowest_ifindex_19171() {
    let mut snapshot = nat_snapshot_with_fabric();
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth5.0".to_string(),
        zone: "lan".to_string(),
        linux_name: "ge-0-0-5".to_string(),
        ifindex: 7,
        hardware_addr: "02:bf:72:05:00:07".to_string(),
        addresses: vec![address("inet", "10.0.61.9/24")],
        ..Default::default()
    });
    let state = build_forwarding_state(&snapshot);
    let order: Vec<i32> = snapshot
        .interfaces
        .iter()
        .filter(|iface| iface.name == "reth1.0" || iface.name == "reth5.0")
        .map(|iface| iface.ifindex)
        .collect();
    assert_eq!(order, vec![24, 7], "FIXTURE: the higher ifindex is listed first");
    let answer = lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))).resolution;
    assert_eq!(answer.egress_ifindex, 7, "the equal-length tie answers the lowest ifindex, got {answer:?}");
}

/// The split-node fixture of census rows 4 and 9/10: `reth6.0` (ifindex 8,
/// RG4, ACTIVE, not peer-owned) carries the broad 172.16.0.0/16; `reth0.80`
/// (12, RG1, peer-owned) the narrow 172.16.80.0/24 inside it.
fn broad_active_narrow_peer_owned() -> crate::ConfigSnapshot {
    let mut snapshot = split_node_snapshot();
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth6.0".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-6".to_string(),
        ifindex: 8,
        redundancy_group: 4,
        hardware_addr: "02:bf:72:06:00:08".to_string(),
        addresses: vec![address("inet", "172.16.0.6/16")],
        ..Default::default()
    });
    snapshot
}

/// Census row 4: gateway binding is now true longest-prefix match across both
/// row sets. A bare gateway inside the narrow peer-owned /24 binds that unit
/// (12), where before the covering broad transit /16 (8) won and the #18517
/// fallback never ran.
#[test]
fn bare_gateway_binds_the_longest_covering_row_even_when_peer_owned_19171() {
    let mut snapshot = broad_active_narrow_peer_owned();
    snapshot.routes.push(route("inet", "inet.0", "10.40.0.0/24", &["172.16.80.1"], 5));
    let state = build_forwarding_state(&snapshot);
    let bound = find_route_v4(&state, "inet.0", "10.40.0.0/24");
    assert_eq!(
        bound.next_hops.iter().map(|nh| nh.ifindex).collect::<Vec<_>>(),
        vec![12],
        "the gateway binds the longest covering row, the peer-owned /24"
    );
}

/// Census rows 9/10: connected-owner attribution. A destination inside the
/// narrow peer-owned /24 is owned by its RG (1), not by the broad active /16's
/// RG (4), which before beat the longer peer-owned ledger prefix.
#[test]
fn connected_owner_is_the_longest_covering_row_even_when_peer_owned_19171() {
    let state = build_forwarding_state(&broad_active_narrow_peer_owned());
    let target = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    assert_eq!(
        crate::afxdp::session_glue::connected_owner_rg_for_target_in_table(&state, target, Some("inet.0")),
        1,
        "the narrow peer-owned /24's RG owns the destination"
    );
    assert_eq!(
        crate::afxdp::session_glue::connected_ifindex_for_target_in_table(&state, target, Some("inet.0")),
        12,
        "and its interface is the connected egress"
    );
}

/// Census row 18: the subnet directed broadcast of a peer-owned prefix is now
/// recognised, so ICMP errors to it are suppressed as for any other subnet.
#[test]
fn peer_owned_subnet_broadcast_is_a_directed_broadcast_19171() {
    let state = build_forwarding_state(&split_node_snapshot());
    // An IPv4 header to the subnet broadcast (the classifier reads bytes
    // 16..20, the destination).
    let mut header = [0u8; 20];
    header[16..20].copy_from_slice(&Ipv4Addr::new(172, 16, 80, 255).octets());
    assert!(
        crate::afxdp::frame::dest_is_directed_broadcast(&state, &header, Some("inet.0")),
        "172.16.80.255 is the peer-owned /24's directed broadcast"
    );
}

/// Census row 15: a configured next-table route no longer outranks a
/// peer-owned connected prefix at least as long. 8.8.8.0/24 leaks to
/// `blue.inet.0`; a peer-owned default-instance unit (`reth8.0`, RG1) also
/// carries 8.8.8.0/24. The connected row wins and HA judges its egress; before,
/// the withheld prefix let the next-table route win.
#[test]
fn peer_owned_connected_prefix_outranks_an_equal_length_next_table_route_19171() {
    let mut snapshot = forwarding_snapshot_with_next_table(true);
    // A CONFIGURED next-table route (the census row's reader,
    // `junos_next_table_winner_v4`), not a kernel-model leak rule: those run
    // before longest-prefix match and no connected row pre-empts them.
    for route in &mut snapshot.routes {
        if route.table == "inet.0" && route.destination == "8.8.8.0/24" {
            route.next_table_route = true;
        }
    }
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth8.0".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-8".to_string(),
        ifindex: 33,
        redundancy_group: 1,
        connected_rg_peer_owned: true,
        hardware_addr: "02:bf:72:08:00:21".to_string(),
        addresses: vec![address("inet", "8.8.8.1/24")],
        ..Default::default()
    });
    let state = build_forwarding_state(&snapshot);
    let answer = lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution;
    assert!(
        matches!(
            answer.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        ) && answer.egress_ifindex == 33,
        "the peer-owned connected /24 outranks the next-table route, got {answer:?}"
    );
}

/// Census row 13: the subnet-router anycast of a peer-owned IPv6 prefix is
/// owned by its table and attributed to the peer-owned unit (12); HA then
/// gates that local delivery on the inactive RG.
#[test]
fn peer_owned_subnet_router_anycast_is_attributed_and_ha_gated_19171() {
    let state = build_forwarding_state(&split_node_snapshot());
    let anycast = IpAddr::V6("2001:559:8585:80::".parse().expect("anycast"));
    let answer = lookup_forwarding_resolution(&state, anycast).resolution;
    assert_eq!(
        (answer.disposition, answer.local_ifindex),
        (ForwardingDisposition::LocalDelivery, 12),
        "the peer-owned prefix's subnet-router anycast is attributed to its unit, got {answer:?}"
    );
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = BTreeMap::from([(1, HAGroupRuntime {
        active: false,
        watchdog_timestamp: now_secs,
        lease: HAForwardingLease::Inactive,
    })]);
    let gated = enforce_ha_resolution_snapshot(&state, &ha, now_secs, answer);
    assert_ne!(
        gated.disposition,
        ForwardingDisposition::LocalDelivery,
        "HA gates the peer-owned unit's local delivery"
    );
}

/// #19171 cost: transit lookups with K peer-owned connected rows in the FIB.
/// Before the fix those rows were withheld, so K = 0 is the master-equivalent
/// cost for every K. The connected rows are scanned linearly
/// (`select_v4_route`), so this is the price of keeping them in transit:
/// - `off-link`: a routed destination, which scans every connected row;
/// - `in-prefix`: a destination inside the LAST peer-owned prefix.
///
/// Ignored, release only:
/// `cargo test --release --bin xpf-userspace-dp -- --ignored --exact
///  afxdp::forwarding::tests_fib_peer_owned_19171::connected_lpm_cost_bench_19171 --nocapture`
#[test]
#[ignore = "MEASUREMENT: #19171 transit LPM cost per peer-owned connected row; gates nothing"]
fn connected_lpm_cost_bench_19171() {
    const N: u32 = 200_000;
    for k in [0u16, 16, 128, 1024] {
        let mut snapshot = split_node_snapshot();
        for i in 0..k {
            snapshot.interfaces.push(InterfaceSnapshot {
                name: format!("reth{}.0", 100 + i),
                zone: "lan".to_string(),
                linux_name: format!("ge-1-{}-{}", i / 256, i % 256),
                ifindex: 1000 + i32::from(i),
                redundancy_group: 5,
                connected_rg_peer_owned: true,
                hardware_addr: format!("02:bf:73:{:02x}:{:02x}:01", i / 256, i % 256),
                addresses: vec![address("inet", &format!("10.{}.{}.1/24", 100 + i / 256, i % 256))],
                ..Default::default()
            });
        }
        let state = build_forwarding_state(&snapshot);
        let in_prefix = if k == 0 {
            IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))
        } else {
            let last = k - 1;
            IpAddr::V4(Ipv4Addr::new(10, (100 + last / 256) as u8, (last % 256) as u8, 77))
        };
        for (label, dst) in [
            ("off-link", IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
            ("in-prefix", in_prefix),
        ] {
            let mut rounds = Vec::new();
            for _ in 0..7 {
                let started = std::time::Instant::now();
                for _ in 0..N {
                    std::hint::black_box(lookup_forwarding_resolution(&state, std::hint::black_box(dst)));
                }
                rounds.push(started.elapsed().as_nanos() as f64 / f64::from(N));
            }
            rounds.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            eprintln!(
                "COST19171A k={k} {label:>9}: median {:.1} ns/op (min {:.1}, max {:.1}) over 7 x {N}",
                rounds[3], rounds[0], rounds[6]
            );
        }
    }
}

/// Census row 14: a leak into a table whose only claim on the destination is
/// a peer-owned connected prefix. `inet.0` leaks 8.8.8.0/24 to `blue.inet.0`;
/// blue's own route for it is removed, and a peer-owned blue unit (`reth9.0`,
/// RG1) carries 8.8.8.1/24. The leak target's claim now counts, so the lookup
/// recurses into blue and answers Connected on that unit (then HA judges it).
/// Before, the withheld prefix gave blue no claim.
#[test]
fn leak_target_claimed_only_by_a_peer_owned_prefix_resolves_its_unit_19171() {
    let mut snapshot = forwarding_snapshot_with_next_table(true);
    snapshot
        .routes
        .retain(|r| !(r.table == "blue.inet.0" && r.destination == "8.8.8.0/24"));
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth9.0".to_string(),
        zone: "wan".to_string(),
        routing_instance: "blue".to_string(),
        linux_name: "ge-0-0-9".to_string(),
        ifindex: 34,
        redundancy_group: 1,
        connected_rg_peer_owned: true,
        hardware_addr: "02:bf:72:09:00:22".to_string(),
        addresses: vec![address("inet", "8.8.8.1/24")],
        ..Default::default()
    });
    let state = build_forwarding_state(&snapshot);
    let answer = lookup_forwarding_resolution(&state, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).resolution;
    assert!(
        matches!(
            answer.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        ) && answer.egress_ifindex == 34,
        "the leak target's peer-owned connected prefix answers, got {answer:?}"
    );
}

/// Census row 4, the IPv6 link-local edge (codex-e). A bare link-local gateway
/// binds only when the table's universe-scope v6 rows collapse to ONE egress.
/// Peer-owned rows now count, so the split node binds exactly as the owner
/// node does:
/// - two candidates (LAN and WAN v6 rows): ambiguous on both;
/// - one candidate (the LAN v6 address removed): the WAN unit on both.
///
/// Before #19171 the split node, blind to its peer-owned WAN row, bound the
/// LAN uniquely in the first shape and nothing in the second.
#[test]
fn link_local_gateway_binds_on_the_split_node_as_on_the_owner_19171() {
    for one_candidate in [false, true] {
        let build = |split: bool| {
            let mut snapshot = if split { split_node_snapshot() } else { nat_snapshot_with_fabric() };
            if one_candidate {
                for iface in &mut snapshot.interfaces {
                    if iface.name == "reth1.0" {
                        iface.addresses.retain(|a| a.family != "inet6");
                    }
                }
            }
            snapshot
                .routes
                .push(route("inet6", "inet6.0", "2001:db8:40::/48", &["fe80::1"], 5));
            let state = build_forwarding_state(&snapshot);
            find_route_v6(&state, "inet6.0", "2001:db8:40::/48")
                .next_hops
                .iter()
                .map(|nh| nh.ifindex)
                .collect::<Vec<_>>()
        };
        let (split, owner) = (build(true), build(false));
        assert_eq!(split, owner, "one_candidate={one_candidate}: the split node binds as the owner does");
        if one_candidate {
            assert_eq!(split, vec![12], "the single candidate is the (peer-owned) WAN unit");
        } else {
            assert!(
                split.iter().all(|ifindex| *ifindex == 0),
                "two candidates are ambiguous: no egress is bound, got {split:?}"
            );
        }
    }
}

/// Lane C3: the provenance test takes the MOST specific covering connected
/// prefix, whatever the row order. Rows are listed broad /16 first (as an
/// unsorted state would have them), with the narrow /24 after it and a /20
/// route. For a target inside the /24, the /20 is NOT more specific than its
/// covering connected prefix; first-match on the /16 would say it is.
#[test]
fn more_specific_route_than_connected_uses_the_most_specific_covering_row_19171() {
    let mut state = ForwardingState::default();
    for (cidr, host, ifindex) in [
        ("172.16.0.0/16", Ipv4Addr::new(172, 16, 0, 1), 8),
        ("172.16.80.0/24", Ipv4Addr::new(172, 16, 80, 1), 12),
    ] {
        state.connected_v4.push(ConnectedRouteV4 {
            prefix: PrefixV4::from_net(cidr.parse().expect("prefix")),
            host,
            ifindex,
            tunnel_endpoint_id: 0,
            table: "inet.0".to_string(),
        });
    }
    state.routes_v4.insert(
        "inet.0".to_string(),
        vec![RouteEntryV4::single(
            PrefixV4::from_net("172.16.80.0/20".parse().expect("prefix")),
            8,
            0,
            Some(Ipv4Addr::new(172, 16, 0, 254)),
            false,
            String::new(),
            5,
        )],
    );
    assert!(
        !more_specific_route_than_connected(&state, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)), None),
        "a /20 is not more specific than the /24 covering the target"
    );
}

/// Lane C3, v6 twin: rows broad /48 first, the narrow /64 after it, and a /56
/// route. For a target inside the /64 the /56 is not more specific.
#[test]
fn more_specific_route_than_connected_uses_the_most_specific_covering_row_v6_19171() {
    let mut state = ForwardingState::default();
    for (cidr, host, ifindex) in [
        ("2001:559:8585::/48", "2001:559:8585::6", 8),
        ("2001:559:8585:80::/64", "2001:559:8585:80::8", 12),
    ] {
        state.connected_v6.push(ConnectedRouteV6 {
            prefix: PrefixV6::from_net(cidr.parse().expect("prefix")),
            host: host.parse().expect("host"),
            scope: 0,
            ifindex,
            tunnel_endpoint_id: 0,
            table: "inet6.0".to_string(),
        });
    }
    state.routes_v6.insert(
        "inet6.0".to_string(),
        vec![RouteEntryV6::single(
            PrefixV6::from_net("2001:559:8585::/56".parse().expect("prefix")),
            8,
            0,
            Some("2001:559:8585::fe".parse().expect("gateway")),
            false,
            String::new(),
            5,
        )],
    );
    assert!(
        !more_specific_route_than_connected(
            &state,
            IpAddr::V6("2001:559:8585:80::200".parse().expect("target")),
            None
        ),
        "a /56 is not more specific than the /64 covering the target"
    );
}

/// #19171 fold 2: a pre-table (`!post_table`) rib-group leak rule covering `ip`
/// whose canonical target table owns a usable route preempts a peer-owned
/// connected prefix in the source table, so `more_specific_route_than_connected`
/// returns `true`. Deferred (`post_table`) leaks and target tables without a
/// usable route remain `false`.
#[test]
fn more_specific_route_than_connected_recognizes_pre_table_leak_over_connected_19171() {
    let target4 = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    let target6 = IpAddr::V6("2001:559:8585:80::200".parse().expect("target6"));

    let mut state = ForwardingState::default();
    state.connected_v4.push(ConnectedRouteV4 {
        prefix: PrefixV4::from_net("172.16.80.0/24".parse().expect("prefix4")),
        host: Ipv4Addr::new(172, 16, 80, 1),
        ifindex: 12,
        tunnel_endpoint_id: 0,
        table: "inet.0".to_string(),
    });
    state.connected_v6.push(ConnectedRouteV6 {
        prefix: PrefixV6::from_net("2001:559:8585:80::/64".parse().expect("prefix6")),
        host: "2001:559:8585:80::1".parse().expect("host6"),
        scope: 0,
        ifindex: 12,
        tunnel_endpoint_id: 0,
        table: "inet6.0".to_string(),
    });
    state.leak_rules_v4.insert(
        "inet.0".to_string(),
        vec![LeakRuleV4 {
            prefix: PrefixV4::from_net("172.16.80.0/24".parse().expect("leak4")),
            next_table: "vrf-a".to_string(),
            rule_priority: 500,
            post_table: false,
            incarnation: 1,
        }],
    );
    state.leak_rules_v6.insert(
        "inet6.0".to_string(),
        vec![LeakRuleV6 {
            prefix: PrefixV6::from_net("2001:559:8585:80::/64".parse().expect("leak6")),
            next_table: "vrf-a".to_string(),
            rule_priority: 500,
            post_table: false,
            incarnation: 1,
        }],
    );

    // Without a usable route in the target table, the pre-table leak misses.
    assert!(
        !more_specific_route_than_connected(&state, target4, None),
        "v4 pre-table leak with empty target table must return false"
    );
    assert!(
        !more_specific_route_than_connected(&state, target6, None),
        "v6 pre-table leak with empty target table must return false"
    );

    // Populate usable routes in the canonical target tables ("vrf-a.inet.0" / "vrf-a.inet6.0").
    state.routes_v4.insert(
        "vrf-a.inet.0".to_string(),
        vec![RouteEntryV4::single(
            PrefixV4::from_net("172.16.80.0/24".parse().expect("route4")),
            8,
            0,
            Some(Ipv4Addr::new(172, 16, 90, 1)),
            false,
            String::new(),
            5,
        )],
    );
    state.routes_v6.insert(
        "vrf-a.inet6.0".to_string(),
        vec![RouteEntryV6::single(
            PrefixV6::from_net("2001:559:8585:80::/64".parse().expect("route6")),
            8,
            0,
            Some("2001:559:8585:90::1".parse().expect("gw6")),
            false,
            String::new(),
            5,
        )],
    );
    assert!(
        more_specific_route_than_connected(&state, target4, None),
        "v4 pre-table leak with usable route in canonical target table must return true"
    );
    assert!(
        more_specific_route_than_connected(&state, target6, None),
        "v6 pre-table leak with usable route in canonical target table must return true"
    );

    // A deferred (`post_table: true`) leak runs AFTER the source table's
    // connected lookup and must not preempt the covering connected prefix.
    state.leak_rules_v4.get_mut("inet.0").unwrap()[0].post_table = true;
    state.leak_rules_v6.get_mut("inet6.0").unwrap()[0].post_table = true;
    assert!(
        !more_specific_route_than_connected(&state, target4, None),
        "v4 post-table leak must not preempt covering connected prefix"
    );
    assert!(
        !more_specific_route_than_connected(&state, target6, None),
        "v6 post-table leak must not preempt covering connected prefix"
    );
}

/// #19171 Stage B (Item 1): `#16270` connected-win (`connected_win_republication_owed_v4/v6`
/// and `table_has_cluster_terminal_v4/v6`) is dead after Stage A and removed.
/// For both IPv4 and IPv6 on a split node with `connected_rg_peer_owned = true`
/// and a `/0` `cluster_terminal` route:
/// - a strictly more-specific operator discard/reject (`/25`, `/65`) stands
///   under LPM (never overridden by connected-win);
/// - an equal-length operator discard/reject (`/24`, `/64`) is beaten directly
///   by the in-transit peer-owned connected row via LPM, then HA-judged to
///   `HAInactive` and fabric-redirected.
#[test]
fn stage_b_connected_win_inert_v4_and_v6_19171() {
    for is_reject in [false, true] {
        let mut snapshot = nat_snapshot_with_fabric();
        snapshot
            .routes
            .retain(|r| r.destination != "0.0.0.0/0" && r.destination != "::/0");
        for iface in &mut snapshot.interfaces {
            if iface.name == "reth0.80" {
                iface.connected_rg_peer_owned = true;
            }
        }
        let mk_route = |family: &str, table: &str, dst: &str, cluster: bool, reject: bool| {
            RouteSnapshot {
                table: table.to_string(),
                family: family.to_string(),
                destination: dst.to_string(),
                next_hops: vec![],
                next_hop_weights: vec![],
                discard: !reject,
                reject,
                cluster_terminal: cluster,
                next_table: String::new(),
                preference: 200,
                rule_priority: 0,
                mtu: 0,
                next_table_route: false,
            }
        };
        snapshot.routes.push(mk_route("inet", "inet.0", "0.0.0.0/0", true, false));
        snapshot.routes.push(mk_route("inet6", "inet6.0", "::/0", true, false));
        snapshot.routes.push(mk_route("inet", "inet.0", "172.16.80.0/25", false, is_reject));
        snapshot.routes.push(mk_route("inet6", "inet6.0", "2001:559:8585:80::/65", false, is_reject));
        snapshot.routes.push(mk_route("inet", "inet.0", "172.16.80.0/24", false, is_reject));
        snapshot.routes.push(mk_route("inet6", "inet6.0", "2001:559:8585:80::/64", false, is_reject));
        let state = build_forwarding_state(&snapshot);
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let ha_rg1_inactive = BTreeMap::from([
            (1, inactive_ha_runtime(now_secs)),
            (2, active_ha_runtime(now_secs)),
        ]);
        let want_op = if is_reject {
            ForwardingDisposition::RejectRoute
        } else {
            ForwardingDisposition::DiscardRoute
        };
        // Strictly more-specific operator discard/reject stands.
        for dst in [
            IpAddr::V4(Ipv4Addr::new(172, 16, 80, 100)),
            IpAddr::V6("2001:559:8585:80::100".parse().expect("v6 more-specific")),
        ] {
            let raw = lookup_forwarding_resolution(&state, dst).resolution;
            assert_eq!(
                raw.disposition, want_op,
                "reject={is_reject} {dst}: more-specific operator terminal must stand, got {raw:?}"
            );
        }
        // Equal-length operator discard/reject loses directly to the in-transit
        // peer-owned connected row via LPM, then HA-judges to HAInactive -> FabricRedirect.
        for dst in [
            IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            IpAddr::V6("2001:559:8585:80:8000::200".parse().expect("v6 equal-len")),
        ] {
            let raw = lookup_forwarding_resolution(&state, dst).resolution;
            assert!(
                matches!(
                    raw.disposition,
                    ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
                ) && raw.egress_ifindex == 12,
                "reject={is_reject} {dst}: in-transit peer-owned connected row must beat equal-length terminal, got {raw:?}"
            );
            let enforced = enforce_ha_resolution_snapshot(&state, &ha_rg1_inactive, now_secs, raw);
            assert_eq!(enforced.disposition, ForwardingDisposition::HAInactive);
            let redirected =
                redirect_via_fabric_if_needed_at(&state, &ha_rg1_inactive, now_secs, enforced, 24, None);
            assert_eq!(redirected.disposition, ForwardingDisposition::FabricRedirect);
        }
    }
}

/// #19171 Stage B (Item 3): in-prefix peer-owned destinations no longer reach
/// `select_source_ifindex_v4/v6` or the stamped cluster-terminal rescue (the
/// dead `by_ifindex_connected` fallback is removed), while off-link / routed
/// destinations hitting a `/0` `cluster_terminal` STILL stamp `source_ifindex`
/// via the gateway-owner fallback and STILL rescue via `#16216`
/// (`discard_route_is_cluster_terminal_peer_owned`) and evict via `#16269`
/// (`discard_route_cluster_terminal_now_local`).
#[test]
fn stage_b_cluster_terminal_offlink_rescue_live_in_prefix_bypassed_19171() {
    let mut snapshot = nat_snapshot_with_fabric();
    snapshot.routes.retain(|r| r.destination != "0.0.0.0/0" && r.destination != "::/0");
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth0.80" {
            iface.connected_rg_peer_owned = true;
        }
    }
    // Add an out-of-table explicit-interface forwarding default (ifindex = 0,
    // gateway inside peer-owned reth0.80) + pref-200 cluster_terminal so off-link
    // destinations select the cluster_terminal and attribute via gateway-owner.
    snapshot.routes.push(RouteSnapshot {
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hops: vec!["172.16.80.1@nonexistent0".to_string()],
        next_hop_weights: vec![],
        discard: false,
        reject: false,
        cluster_terminal: false,
        next_table: String::new(),
        preference: 5,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    snapshot.routes.push(RouteSnapshot {
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "::/0".to_string(),
        next_hops: vec!["2001:559:8585:80::1@nonexistent0".to_string()],
        next_hop_weights: vec![],
        discard: false,
        reject: false,
        cluster_terminal: false,
        next_table: String::new(),
        preference: 5,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    for (family, table, dst) in [
        ("inet", "inet.0", "0.0.0.0/0"),
        ("inet6", "inet6.0", "::/0"),
    ] {
        snapshot.routes.push(RouteSnapshot {
            table: table.to_string(),
            family: family.to_string(),
            destination: dst.to_string(),
            next_hops: vec![],
            next_hop_weights: vec![],
            discard: true,
            reject: false,
            cluster_terminal: true,
            next_table: String::new(),
            preference: 200,
            rule_priority: 0,
            mtu: 0,
            next_table_route: false,
        });
    }
    let state = build_forwarding_state(&snapshot);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha_active = BTreeMap::from([(1, active_ha_runtime(now_secs))]);
    let ha_inactive = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);

    // In-prefix targets bypass the cluster terminal completely (hit Connected).
    for dst in [
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        IpAddr::V6("2001:559:8585:80::200".parse().expect("v6 in-prefix")),
    ] {
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        assert!(
            matches!(
                raw.disposition,
                ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
            ) && raw.egress_ifindex == 12,
            "{dst}: in-prefix peer-owned target must bypass cluster_terminal, got {raw:?}"
        );
    }

    // Off-link targets hit ClusterTerminalHAInactive with source_ifindex == 12,
    // preserve provenance across demotion, rescue when peer-owned (#16216), and
    // evict when local (#16269).
    for dst in [
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V6("2001:4860:4860::8888".parse().expect("v6 off-link")),
    ] {
        let raw = lookup_forwarding_resolution(&state, dst).resolution;
        assert_eq!(
            raw.disposition,
            ForwardingDisposition::ClusterTerminalHAInactive,
            "{dst}: off-link target must hit cluster_terminal, got {raw:?}"
        );
        assert_eq!(
            raw.source_ifindex, 12,
            "{dst}: gateway-owner attribution must stamp source_ifindex=12"
        );
        let demoted = enforce_ha_resolution_snapshot(&state, &ha_active, now_secs, raw);
        assert_eq!(demoted.disposition, ForwardingDisposition::DiscardRoute);
        assert_eq!(demoted.source_ifindex, 12, "{dst}: #16216 provenance preserved");
        assert!(discard_route_is_cluster_terminal_peer_owned(
            &state,
            &ha_inactive,
            now_secs,
            &demoted
        ));
        assert!(discard_route_cluster_terminal_now_local(
            &state, &ha_active, now_secs, &demoted
        ));
        let rescued =
            redirect_via_fabric_if_needed_at(&state, &ha_inactive, now_secs, demoted, 24, None);
        assert_eq!(
            rescued.disposition,
            ForwardingDisposition::FabricRedirect,
            "{dst}: #16216 off-link rescue must remain live"
        );
    }
}

/// #19171 Stage B (Items 2 & 5): after removing the dead pre-enforce #15958b
/// retain call and raw-return arm in `reverse_resolution_for_session_in_table_gated`
/// plus the transient owner-active retain arm in `rehome_or_retain_fabric_redirect`,
/// split-node fabric-ingress reverse synthesis still redirects with a peer, fails
/// closed to `HAInactive` with no peer (Stage A 2a), and delivers locally once
/// the LAN RG is active (both IPv4 and IPv6).
#[test]
fn stage_b_reverse_synth_and_rehome_simplification_19171() {
    let mut snapshot = nat_snapshot_with_fabric();
    for iface in &mut snapshot.interfaces {
        if iface.name == "reth1.0" {
            iface.connected_rg_peer_owned = true;
        }
    }
    let state = build_forwarding_state(&snapshot);
    let mut no_fabric = build_forwarding_state(&snapshot);
    no_fabric.fabrics.clear();
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let lan_zone = state.egress_zone_id(24);
    let split = BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, inactive_ha_runtime(now_secs)),
    ]);
    let both_active = BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, active_ha_runtime(now_secs)),
    ]);

    for client in [
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        IpAddr::V6("2001:559:8585:ef00::102".parse().expect("lan v6")),
    ] {
        // Fabric-ingress synthesis with inactive LAN RG2 and fabric peer -> FabricRedirect.
        let redirected = crate::afxdp::shared_ops::reverse_resolution_for_session_in_table_gated(
            &state, &split, &neighbors, client, lan_zone, true, now_secs, false, None, false, None,
        );
        assert_eq!(
            redirected.disposition,
            ForwardingDisposition::FabricRedirect,
            "{client}: split fabric-ingress synthesis must redirect over fabric, got {redirected:?}"
        );
        // Same with no fabric peer -> HAInactive on LAN egress 24 (never WAN 12).
        let fail_closed = crate::afxdp::shared_ops::reverse_resolution_for_session_in_table_gated(
            &no_fabric, &split, &neighbors, client, lan_zone, true, now_secs, false, None, false,
            None,
        );
        assert_eq!(
            (fail_closed.disposition, fail_closed.egress_ifindex),
            (ForwardingDisposition::HAInactive, 24),
            "{client}: no-peer split synthesis must fail closed to HAInactive on LAN, got {fail_closed:?}"
        );
        // Once LAN RG2 is active -> local LAN egress 24.
        let local = crate::afxdp::shared_ops::reverse_resolution_for_session_in_table_gated(
            &state,
            &both_active,
            &neighbors,
            client,
            lan_zone,
            true,
            now_secs,
            false,
            None,
            false,
            None,
        );
        assert!(
            matches!(
                local.disposition,
                ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
            ) && local.egress_ifindex == 24,
            "{client}: active LAN RG2 must resolve locally on egress 24, got {local:?}"
        );
    }
}
