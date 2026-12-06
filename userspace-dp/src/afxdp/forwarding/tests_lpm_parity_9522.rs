//! #9522 Phase 0: selected lookup-semantic coverage for the route FIB.
//!
//! Parity corpus pinning what today's linear-scan lookup DECIDES, so a future
//! LPM cutover (or any table-growth fix) proves equivalence against cells rather
//! than prose.
//!
//! Construction is snapshot-build EXCLUSIVELY (`build_forwarding_state`), so every
//! cell exercises the production sort path — never a copied comparator. Gateway
//! next-hops resolve through the #4446 table-scoped connected inference; the
//! complementary gates live at `forwarding_build/tests.rs:3315+` (#6568 ingest),
//! `:3525+` (gateway inference) and `tests.rs:2746` (IPv6 canonical table), cited
//! here rather than duplicated.
//!
//! Fixture hygiene (reviewer-mandated): positive DISTINCT egress ifindices, tunnel IDs
//! zero, EMPTY static and dynamic neighbor maps, probe ranges avoid local addresses
//! (else `LocalDelivery`). Winner is read as `(disposition, egress_ifindex)` —
//! `MissingNeighbor` still attributes the winning route's egress, so no neighbor
//! seeding is needed and none is performed.

use super::super::forwarding_build::*;
use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// lan `ge-0/0/0` (ifindex 11, 10.99.0.1/24 + 2001:db8:99::1/64) and wan `ge-0/0/1`
/// (ifindex 12, 192.0.2.10/24 + 2001:db8:98::1/64). Connected: 10.99.0.0/24 (11),
/// 192.0.2.0/24 (12), and the v6 /64s. Gateways resolving per #4446: 10.99.0.2 → 11,
/// 192.0.2.1 → 12, 2001:db8:99::2 → 11, 2001:db8:98::2 → 12. None of the gateway
/// addresses is a local address, so probes never hit `LocalDelivery` for that reason.
fn base_snapshot() -> crate::ConfigSnapshot {
    crate::ConfigSnapshot {
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/0".into(),
                ifindex: 11,
                hardware_addr: "02:00:00:00:00:0b".into(),
                addresses: vec![
                    crate::InterfaceAddressSnapshot {
                        family: "inet".into(),
                        address: "10.99.0.1/24".into(),
                        ..Default::default()
                    },
                    crate::InterfaceAddressSnapshot {
                        family: "inet6".into(),
                        address: "2001:db8:99::1/64".into(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/1".into(),
                ifindex: 12,
                hardware_addr: "02:00:00:00:00:0c".into(),
                addresses: vec![
                    crate::InterfaceAddressSnapshot {
                        family: "inet".into(),
                        address: "192.0.2.10/24".into(),
                        ..Default::default()
                    },
                    crate::InterfaceAddressSnapshot {
                        family: "inet6".into(),
                        address: "2001:db8:98::1/64".into(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        ],
        ..Default::default()
    }
}

fn v4_route(destination: &str, next_hops: Vec<&str>, preference: i32) -> crate::RouteSnapshot {
    crate::RouteSnapshot { reject: false, cluster_terminal: false, table: "inet.0".into(),
    family: "inet".into(),
    destination: destination.into(),
    next_hops: next_hops.into_iter().map(str::to_string).collect(),
    preference,
    ..Default::default() }
}

fn v6_route(destination: &str, next_hops: Vec<&str>, preference: i32) -> crate::RouteSnapshot {
    crate::RouteSnapshot { reject: false, cluster_terminal: false, table: "inet6.0".into(),
    family: "inet6".into(),
    destination: destination.into(),
    next_hops: next_hops.into_iter().map(str::to_string).collect(),
    preference,
    ..Default::default() }
}

fn state_with(routes: Vec<crate::RouteSnapshot>) -> ForwardingState {
    let mut snapshot = base_snapshot();
    snapshot.routes = routes;
    build_forwarding_state(&snapshot)
}

fn empty_neighbors() -> Arc<ShardedNeighborMap> {
    Arc::new(ShardedNeighborMap::new())
}

fn resolve_v4(state: &ForwardingState, dst: Ipv4Addr) -> ForwardingResolution {
    lookup_forwarding_resolution_in_table_with_dynamic(state,
    &empty_neighbors(),
    IpAddr::V4(dst),
    Some("inet.0"),).resolution
}

fn resolve_v6(state: &ForwardingState, dst: Ipv6Addr) -> ForwardingResolution {
    lookup_forwarding_resolution_in_table_with_dynamic(state,
    &empty_neighbors(),
    IpAddr::V6(dst),
    Some("inet6.0"),).resolution
}

/// Explicit-hash ECMP entry point (`inner_ecmp`, documented exception to the plain
/// wrapper: the plain wrapper threads `ecmp_flow_hash = None`, i.e. destination
/// hashing only). The hash is used VERBATIM as the spread value.
fn resolve_ecmp_v4(state: &ForwardingState, dst: Ipv4Addr, hash: u64) -> ForwardingResolution {
    lookup_forwarding_resolution_inner_ecmp(state,
    None,
    IpAddr::V4(dst),
    Some("inet.0"),
    Some(hash),).resolution
}

#[test]
fn selected_route_mtu_is_stamped_on_resolution_11411() {
    let mut constrained = v4_route("198.51.100.0/24", vec!["192.0.2.1"], 100);
    constrained.mtu = 1400;
    let constrained = resolve_v4(
        &state_with(vec![constrained]),
        Ipv4Addr::new(198, 51, 100, 23),
    );
    assert_eq!(constrained.route_mtu, 1400);

    let unconstrained = resolve_v4(
        &state_with(vec![v4_route(
            "198.51.100.0/24",
            vec!["192.0.2.1"],
            100,
        )]),
        Ipv4Addr::new(198, 51, 100, 23),
    );
    assert_eq!(unconstrained.route_mtu, 0);
}

// ---------------------------------------------------------------------------
// v4 longest-match / preference / stability
// ---------------------------------------------------------------------------

/// NOVEL: no longest-prefix test exists in tree. A /24 with a far worse
/// preference still beats a /8.
///
/// FAIL-ON-REVERT: route the tie-break preference-first and 10.1.2.3 resolves
/// via 192.0.2.1 (egress 12) instead of 10.99.0.2 (egress 11).
#[test]
fn longest_match_beats_better_preference_9522() {
    let state = state_with(vec![
        v4_route("10.0.0.0/8", vec!["192.0.2.1"], 5),
        v4_route("10.1.0.0/16", vec!["10.99.0.2"], 200),
    ]);
    let r = resolve_v4(&state, Ipv4Addr::new(10, 1, 2, 3));
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(
        r.egress_ifindex, 11,
        "longest match (/16 via 10.99.0.2) must win over the better-preference /8"
    );
}

/// Deliberate RE-HOMING of #2390 (`tests.rs:4679`) into the unified parity
/// contract — stated as re-homing, not novel coverage.
#[test]
fn same_prefix_lowest_preference_wins_9522() {
    let state = state_with(vec![
        v4_route("172.16.0.0/12", vec!["192.0.2.1"], 10),
        v4_route("172.16.0.0/12", vec!["10.99.0.2"], 5),
        v4_route("172.16.0.0/12", vec!["192.0.2.1"], 7),
    ]);
    let r = resolve_v4(&state, Ipv4Addr::new(172, 16, 5, 5));
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r.egress_ifindex, 11, "lowest preference (5) must win");
}

/// #11454 agreement cell: preference 1 is emitted as FRR distance 1 and
/// remains the most-preferred ordinary route in the Rust FIB when compared
/// with a preference-5 route for the same prefix.
#[test]
fn preference_one_is_more_preferred_than_five_11454() {
    let state = state_with(vec![
        v4_route("172.16.0.0/12", vec!["192.0.2.1"], 5),
        v4_route("172.16.0.0/12", vec!["10.99.0.2"], 1),
    ]);
    let r = resolve_v4(&state, Ipv4Addr::new(172, 16, 5, 5));
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(
        r.egress_ifindex, 11,
        "Rust preference 1 must win over preference 5, matching FRR distance 1"
    );
}

/// NOVEL: equal (prefix, preference) keeps insertion order (stable sort +
/// first match). Listed first: 192.0.2.1 (egress 12).
#[test]
fn equal_preference_keeps_insertion_order_9522() {
    let state = state_with(vec![
        v4_route("198.51.100.0/24", vec!["192.0.2.1"], 5),
        v4_route("198.51.100.0/24", vec!["10.99.0.2"], 5),
    ]);
    let r = resolve_v4(&state, Ipv4Addr::new(198, 51, 100, 7));
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(
        r.egress_ifindex, 12,
        "stable sort must keep the first-inserted equal route winning"
    );
}

/// The HONEST direction of the stability property: reversing the tie changes
/// the winner. A corpus claiming order-independence WITH ties would be false
/// (stable sort + first match). Revert stability (e.g. unstable sort) and this
/// pair goes nondeterministic rather than cleanly swapped.
#[test]
fn reversed_tie_changes_winner_9522() {
    let state = state_with(vec![
        v4_route("198.51.100.0/24", vec!["10.99.0.2"], 5),
        v4_route("198.51.100.0/24", vec!["192.0.2.1"], 5),
    ]);
    let r = resolve_v4(&state, Ipv4Addr::new(198, 51, 100, 7));
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(
        r.egress_ifindex, 11,
        "reversed insertion order must reverse the tied winner"
    );
}

/// Order-independence holds ONLY for distinct (prefix, preference) keys — the
/// same set built in two snapshot orders resolves identically over a sweep
/// (this is the property a chunked transfer's sort-then-install relies on).
/// The 10/8 + 10.1/16 overlap is load-bearing: without prefix-length sorting,
/// forward insertion order finds the /8 first (egress 12) for 10.1.x.x probes.
#[test]
fn distinct_key_reassembly_order_independent_9522() {
    let forward = state_with(vec![
        v4_route("10.0.0.0/8", vec!["192.0.2.1"], 5),
        v4_route("10.1.0.0/16", vec!["10.99.0.2"], 5),
        v4_route("172.16.0.0/12", vec!["10.99.0.2"], 5),
    ]);
    let reversed = state_with(vec![
        v4_route("172.16.0.0/12", vec!["10.99.0.2"], 5),
        v4_route("10.1.0.0/16", vec!["10.99.0.2"], 5),
        v4_route("10.0.0.0/8", vec!["192.0.2.1"], 5),
    ]);
    // Expected winners pin the sort itself, not just cross-order equivalence:
    // the overlapping /16 must beat the /8 in BOTH orders.
    for (dst, expected_egress) in [
        (Ipv4Addr::new(10, 1, 2, 3), 11),
        (Ipv4Addr::new(10, 2, 2, 2), 12),
        (Ipv4Addr::new(172, 16, 5, 5), 11),
    ] {
        for (which, state) in [("forward", &forward), ("reversed", &reversed)] {
            let r = resolve_v4(state, dst);
            assert_eq!(
                r.disposition,
                ForwardingDisposition::MissingNeighbor,
                "{which} build must attribute (dst {dst})"
            );
            assert_eq!(
                r.egress_ifindex, expected_egress,
                "{which} build must route (dst {dst}) via the longest match"
            );
        }
    }
    // Cross-order equivalence sweep, including a miss in both builds.
    for octet in [1u8, 2, 3] {
        let probes = [
            Ipv4Addr::new(10, octet, 1, 1),
            Ipv4Addr::new(172, 16, octet, 5),
            Ipv4Addr::new(198, 51, 100, octet),
            Ipv4Addr::new(203, 0, 113, octet),
        ];
        for dst in probes {
            let a = resolve_v4(&forward, dst);
            let b = resolve_v4(&reversed, dst);
            assert_eq!(
                (a.disposition as u8, a.egress_ifindex),
                (b.disposition as u8, b.egress_ifindex),
                "distinct-key sets must resolve identically regardless of build order (dst {dst})"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// v4 discard / next-table / NoRoute
// ---------------------------------------------------------------------------

/// A selected discard route never falls back to a less-specific ancestor.
#[test]
fn discard_never_falls_back_to_ancestor_9522() {
    let mut snap = base_snapshot();
    snap.routes = vec![
        v4_route("10.0.0.0/8", vec!["192.0.2.1"], 5),
        crate::RouteSnapshot {
            discard: true,
            mtu: 0,
            ..v4_route("10.1.0.0/16", vec![], 5)
        },
    ];
    let state = build_forwarding_state(&snap);
    let r = resolve_v4(&state, Ipv4Addr::new(10, 1, 2, 3));
    assert_eq!(r.disposition, ForwardingDisposition::DiscardRoute);
    assert_eq!(r.egress_ifindex, 0);
}

/// A target-table miss lets a more-specific ordinary main-table route win:
/// stage 1 misses the next-table rule, then stage 2 performs ordinary LPM.
#[test]
fn next_table_loses_longest_match_9522() {
    let mut snap = base_snapshot();
    snap.routes = vec![
        crate::RouteSnapshot {
            next_table: "other.inet.0".into(),
            mtu: 0,
            ..v4_route("10.2.0.0/16", vec!["192.0.2.1"], 5)
        },
        v4_route("10.2.3.0/24", vec!["192.0.2.1"], 5),
    ];
    let state = build_forwarding_state(&snap);
    let r = resolve_v4(&state, Ipv4Addr::new(10, 2, 3, 4));
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(
        r.egress_ifindex, 12,
        "the longer direct /24 must win over the next-table /16"
    );
}

/// An unresolvable next-table target is a rule miss, not a synthetic recursion
/// terminal. The source table's ordinary LPM remains available.
#[test]
fn next_table_unresolvable_chain_is_noroute_9522() {
    let mut snap = base_snapshot();
    snap.routes = vec![crate::RouteSnapshot {
        next_table: "inet.0".into(),
        mtu: 0,
        ..v4_route("10.5.0.0/16", vec![], 5)
    }];
    let state = build_forwarding_state(&snap);
    let r = resolve_v4(&state, Ipv4Addr::new(10, 5, 1, 1));
    assert_eq!(
        r.disposition,
        ForwardingDisposition::NoRoute,
        "a rule target with no ordinary route must fall through as a miss"
    );
}

/// A next-table reference to a MISSING target table terminates as `(NoRoute,
/// 0)` (the recursion arm finds no table) rather than recursing forever.
#[test]
fn next_table_missing_target_is_noroute_9522() {
    let mut snap = base_snapshot();
    snap.routes = vec![crate::RouteSnapshot {
        next_table: "missing.inet.0".into(),
        mtu: 0,
        ..v4_route("10.6.0.0/16", vec![], 5)
    }];
    let state = build_forwarding_state(&snap);
    let r = resolve_v4(&state, Ipv4Addr::new(10, 6, 1, 1));
    assert_eq!(r.disposition, ForwardingDisposition::NoRoute);
    assert_eq!(r.egress_ifindex, 0);
}

/// No STATIC routes (connected /24s+/64s from the fixture interfaces are still
/// present) ⇒ `(NoRoute, 0)` for an unconnected probe.
#[test]
fn noroute_no_static_routes_9522() {
    let state = state_with(vec![]);
    let r = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 9));
    assert_eq!(r.disposition, ForwardingDisposition::NoRoute);
    assert_eq!(r.egress_ifindex, 0);
}

/// A miss inside a POPULATED table is also `(NoRoute, 0)` — no-static-routes
/// coverage alone does not pin the populated-table miss path.
#[test]
fn noroute_outside_prefix_populated_table_9522() {
    let state = state_with(vec![v4_route("10.0.0.0/8", vec!["192.0.2.1"], 5)]);
    let r = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 9));
    assert_eq!(r.disposition, ForwardingDisposition::NoRoute);
    assert_eq!(r.egress_ifindex, 0);
}

// ---------------------------------------------------------------------------
// v4 connected composition (three prefix-length relations) + table scoping
// ---------------------------------------------------------------------------

/// Connected /24 beats a SHORTER static /16.
#[test]
fn connected_longer_than_route_wins_9522() {
    let state = state_with(vec![v4_route("192.0.0.0/16", vec!["10.99.0.2"], 5)]);
    let r = resolve_v4(&state, Ipv4Addr::new(192, 0, 2, 50));
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r.egress_ifindex, 12, "longer connected /24 must win");
}

/// Connected /24 beats an EQUAL static /24 regardless of static preference.
#[test]
fn connected_equal_to_route_wins_9522() {
    let state = state_with(vec![v4_route("192.0.2.0/24", vec!["10.99.0.2"], 1)]);
    let r = resolve_v4(&state, Ipv4Addr::new(192, 0, 2, 50));
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(
        r.egress_ifindex, 12,
        "equal-length connected must win over the static, preference notwithstanding"
    );
}

/// Connected /24 LOSES to a longer static /25.
#[test]
fn connected_shorter_than_route_loses_9522() {
    let state = state_with(vec![v4_route("10.99.0.128/25", vec!["192.0.2.1"], 5)]);
    let r = resolve_v4(&state, Ipv4Addr::new(10, 99, 0, 130));
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r.egress_ifindex, 12, "longer static /25 must win");
}

/// A connected prefix owned by another routing instance never matches
/// (table-scoped connected, #2388). Separate snapshot: red (101) + blue (202)
/// share 10.99.1.0/24.
#[test]
fn connected_is_table_scoped_9522() {
    let snapshot = crate::ConfigSnapshot {
        interfaces: vec![
            crate::InterfaceSnapshot {
                name: "ge-0/0/3".into(),
                ifindex: 101,
                routing_instance: "red".into(),
                hardware_addr: "02:00:00:00:00:65".into(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.99.1.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::InterfaceSnapshot {
                name: "ge-0/0/4".into(),
                ifindex: 202,
                routing_instance: "blue".into(),
                hardware_addr: "02:00:00:00:00:ca".into(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.99.1.2/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let state = build_forwarding_state(&snapshot);
    let neighbors = empty_neighbors();
    let red = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V4(Ipv4Addr::new(10, 99, 1, 50)),
        Some("red.inet.0"),
    )
    .resolution;
    let blue = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &neighbors,
        IpAddr::V4(Ipv4Addr::new(10, 99, 1, 50)),
        Some("blue.inet.0"),
    )
    .resolution;
    assert_eq!(red.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(blue.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(red.egress_ifindex, 101, "red lookup must use red's interface");
    assert_eq!(blue.egress_ifindex, 202, "blue lookup must use blue's interface");
}

// ---------------------------------------------------------------------------
// v4 ECMP (explicit-hash entry point, exact members)
// ---------------------------------------------------------------------------

/// Exact member selection at supplied hashes (documented exception: the
/// `inner_ecmp` entry — the plain wrapper threads `None`, i.e. destination
/// hashing only). Two gateways ⇒ egresses 11, 12; hash selects `members[h % 2]`
/// identically under the live and all-dead arms (shared liveness state), so the
/// assertions hold under both.
#[test]
fn ecmp_exact_member_at_explicit_hash_9522() {
    let state = state_with(vec![v4_route(
        "203.0.113.0/24",
        vec!["10.99.0.2", "192.0.2.1"],
        5,
    )]);
    let dst = Ipv4Addr::new(203, 0, 113, 7);
    let r0 = resolve_ecmp_v4(&state, dst, 0);
    let r1 = resolve_ecmp_v4(&state, dst, 1);
    assert_eq!(r0.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r1.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r0.egress_ifindex, 11);
    assert_eq!(r1.egress_ifindex, 12);
}

/// #11402: route weights stay parallel to authored legs. Missing, short, and
/// zero entries default to one; live weighted selection preserves leg order.
#[test]
fn weighted_ecmp_fib_preserves_leg_order_and_1_to_4_split_11402() {
    for (weights, expected) in [
        (vec![], vec![1, 1, 1]),
        (vec![2], vec![2, 1, 1]),
        (vec![0, 4, 0], vec![1, 4, 1]),
    ] {
        let mut route = v4_route(
            "203.0.114.0/24",
            vec!["10.99.0.2", "192.0.2.1", "192.0.2.2"],
            5,
        );
        route.next_hop_weights = weights;
        let state = state_with(vec![route]);
        let built = state.routes_v4.get("inet.0").expect("inet.0 table");
        let legs = &built[0].next_hops;
        assert_eq!(
            legs.iter().map(|leg| leg.weight).collect::<Vec<_>>(),
            expected,
            "missing/short/zero weight entries must default to one"
        );
        assert_eq!(legs[0].next_hop, Some(Ipv4Addr::new(10, 99, 0, 2)));
        assert_eq!(legs[1].next_hop, Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(legs[2].next_hop, Some(Ipv4Addr::new(192, 0, 2, 2)));
    }

    let mut route = v4_route(
        "203.0.115.0/24",
        vec!["10.99.0.2", "192.0.2.1"],
        5,
    );
    route.next_hop_weights = vec![1, 4];
    let mut snapshot = base_snapshot();
    snapshot.routes = vec![route];
    snapshot.neighbors = vec![
        crate::NeighborSnapshot {
            interface: "ge-0-0-0".to_string(),
            ifindex: 11,
            family: "inet".to_string(),
            ip: "10.99.0.2".to_string(),
            mac: "00:11:22:33:44:55".to_string(),
            state: "reachable".to_string(),
            ..Default::default()
        },
        crate::NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex: 12,
            family: "inet".to_string(),
            ip: "192.0.2.1".to_string(),
            mac: "00:11:22:33:44:66".to_string(),
            state: "reachable".to_string(),
            ..Default::default()
        },
    ];
    let state = build_forwarding_state(&snapshot);
    let dst = Ipv4Addr::new(203, 0, 115, 7);

    let mut first = 0usize;
    let mut second = 0usize;
    for hash in 0u64..100 {
        let resolution = resolve_ecmp_v4(&state, dst, hash);
        assert_eq!(resolution.disposition, ForwardingDisposition::ForwardCandidate);
        match resolution.egress_ifindex {
            11 => first += 1,
            12 => second += 1,
            other => panic!("weighted ECMP selected unexpected egress {other}"),
        }
    }
    assert!(
        (10..=30).contains(&first) && (70..=90).contains(&second),
        "1:4 weights should approximate a 20/80 share over 100 hashes, got ({first}, {second})",
    );
}

/// Reordering the authored slice must not change the logical rendezvous
/// winner: candidate identity is the stable gateway/interface tuple, not
/// vector position.
#[test]
fn ecmp_reordered_candidates_keep_logical_winner_9522() {
    let forward = state_with(vec![v4_route(
        "203.0.113.0/24",
        vec!["192.0.2.1", "10.99.0.2"],
        5,
    )]);
    let reversed = state_with(vec![v4_route(
        "203.0.113.0/24",
        vec!["10.99.0.2", "192.0.2.1"],
        5,
    )]);
    let mut winners = std::collections::BTreeSet::new();
    for last in 1u8..=32 {
        let dst = Ipv4Addr::new(203, 0, 113, last);
        let a = resolve_v4(&forward, dst);
        let b = resolve_v4(&reversed, dst);
        assert_eq!(a.disposition, ForwardingDisposition::MissingNeighbor);
        assert_eq!(b.disposition, ForwardingDisposition::MissingNeighbor);
        assert_eq!(a.egress_ifindex, b.egress_ifindex, "dst {dst}");
        assert_eq!(a.next_hop, b.next_hop, "dst {dst}");
        winners.insert(a.egress_ifindex);
    }
    assert_eq!(
        winners,
        std::collections::BTreeSet::from([11, 12]),
        "candidate reordering must preserve both members and their selection",
    );
}

/// Sweep containment + per-destination repeatability via the PLAIN wrapper
/// (destination hashing): every winner ∈ the authored slice; same dst twice ⇒
/// same winner. NO exact dst→member map is pinned (bitmask internals may evolve
/// without changing selection — GLM F6).
#[test]
fn ecmp_sweep_contained_and_repeatable_9522() {
    let state = state_with(vec![v4_route(
        "203.0.113.0/24",
        vec!["10.99.0.2", "192.0.2.1"],
        5,
    )]);
    for last in 1u8..=16 {
        let dst = Ipv4Addr::new(203, 0, 113, last);
        let a = resolve_v4(&state, dst);
        let b = resolve_v4(&state, dst);
        assert_eq!(
            a.disposition,
            ForwardingDisposition::MissingNeighbor,
            "sweep winners attribute via MissingNeighbor (dst {dst})"
        );
        assert!(
            a.egress_ifindex == 11 || a.egress_ifindex == 12,
            "every ECMP winner must come from the authored slice (dst {dst})"
        );
        assert_eq!(
            (a.disposition as u8, a.egress_ifindex),
            (b.disposition as u8, b.egress_ifindex),
            "same destination must reselect identically (dst {dst})"
        );
    }
}

// ---------------------------------------------------------------------------
// v6 twins (the v6 preference tie-break has NO tree coverage — NOVEL)
// ---------------------------------------------------------------------------

#[test]
fn v6_longest_match_beats_better_preference_9522() {
    let mut snap = base_snapshot();
    snap.routes = vec![
        v6_route("2001:db8::/32", vec!["2001:db8:98::2"], 5),
        v6_route("2001:db8:100::/48", vec!["2001:db8:99::2"], 200),
    ];
    let state = build_forwarding_state(&snap);
    let r = resolve_v6(&state, "2001:db8:100::5".parse().unwrap());
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r.egress_ifindex, 11, "longest v6 match must win over preference");
}

#[test]
fn v6_same_prefix_lowest_preference_wins_9522() {
    let mut snap = base_snapshot();
    snap.routes = vec![
        v6_route("2001:db8:200::/48", vec!["2001:db8:98::2"], 10),
        v6_route("2001:db8:200::/48", vec!["2001:db8:99::2"], 5),
    ];
    let state = build_forwarding_state(&snap);
    let r = resolve_v6(&state, "2001:db8:200::7".parse().unwrap());
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r.egress_ifindex, 11, "lowest v6 preference must win");
}

#[test]
fn v6_connected_longer_than_route_wins_9522() {
    let mut snap = base_snapshot();
    snap.routes = vec![v6_route("2001:db8::/32", vec!["2001:db8:99::2"], 5)];
    let state = build_forwarding_state(&snap);
    let r = resolve_v6(&state, "2001:db8:98::50".parse().unwrap());
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r.egress_ifindex, 12, "longer connected v6 /64 must win");
}

#[test]
fn v6_connected_equal_to_route_wins_9522() {
    let mut snap = base_snapshot();
    snap.routes = vec![v6_route("2001:db8:98::/64", vec!["2001:db8:99::2"], 1)];
    let state = build_forwarding_state(&snap);
    let r = resolve_v6(&state, "2001:db8:98::50".parse().unwrap());
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r.egress_ifindex, 12, "equal-length connected v6 must win");
}

#[test]
fn v6_connected_shorter_than_route_loses_9522() {
    let mut snap = base_snapshot();
    snap.routes = vec![v6_route("2001:db8:99::/80", vec!["2001:db8:98::2"], 5)];
    let state = build_forwarding_state(&snap);
    let r = resolve_v6(&state, "2001:db8:99::130".parse().unwrap());
    assert_eq!(r.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(r.egress_ifindex, 12, "longer static v6 /80 must win");
}

#[test]
fn v6_noroute_no_static_routes_9522() {
    let snap = base_snapshot();
    let state = build_forwarding_state(&snap);
    let r = resolve_v6(&state, "2001:db8:100::9".parse().unwrap());
    assert_eq!(r.disposition, ForwardingDisposition::NoRoute);
    assert_eq!(r.egress_ifindex, 0);
}

// #6568 ingest fail-closed + IPv6 canonical-table normalization are cited,
// not duplicated: `forwarding_build/tests.rs:3315-3367` (fail-closed +
// anti-over-reject) and `forwarding/tests.rs:2746` (v6 routes emitted in
// `inet` normalize into `inet6.0`). A trie cutover must keep both green;
// no new cell here duplicates them.

fn floating_static_snapshot_11316(
    neighbors: Vec<crate::NeighborSnapshot>,
) -> crate::ConfigSnapshot {
    let mut snapshot = base_snapshot();
    snapshot.routes = vec![
        v4_route("203.0.113.0/24", vec!["10.99.0.2"], 5),
        v4_route("203.0.113.0/24", vec!["192.0.2.1"], 250),
        v6_route("2001:db8:300::/48", vec!["2001:db8:99::2"], 5),
        v6_route("2001:db8:300::/48", vec!["2001:db8:98::2"], 250),
    ];
    snapshot.neighbors = neighbors;
    snapshot
}

fn reachable_neighbor_11316(
    interface: &str,
    ifindex: i32,
    family: &str,
    ip: &str,
    mac: &str,
) -> crate::NeighborSnapshot {
    crate::NeighborSnapshot {
        interface: interface.into(),
        ifindex,
        family: family.into(),
        ip: ip.into(),
        mac: mac.into(),
        state: "reachable".into(),
        router: true,
        link_local: false,
    }
}

/// A qualified floating-static's backup is a separate preference row, so
/// same-prefix route selection must continue to it when the primary neighbor
/// is absent but the backup is resolved.
///
/// FAIL-ON-REVERT: the single `routes.iter().find(prefix.contains)` selects
/// the primary (egress 11) and returns MissingNeighbor instead of forwarding
/// through the live backup (egress 12), for both address families.
#[test]
fn floating_static_uses_live_backup_when_primary_missing_v4_v6_11316() {
    let snapshot = floating_static_snapshot_11316(vec![
        reachable_neighbor_11316(
            "ge-0-0-1",
            12,
            "inet",
            "192.0.2.1",
            "00:11:22:33:44:66",
        ),
        reachable_neighbor_11316(
            "ge-0-0-1",
            12,
            "inet6",
            "2001:db8:98::2",
            "00:11:22:33:44:67",
        ),
    ]);
    let state = build_forwarding_state(&snapshot);

    let v4 = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(v4.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(v4.egress_ifindex, 12, "v4 must use the live backup");
    assert_eq!(v4.next_hop, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    assert_eq!(v4.neighbor_mac, Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x66]));

    let v6 = resolve_v6(&state, "2001:db8:300::5".parse().unwrap());
    assert_eq!(v6.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(v6.egress_ifindex, 12, "v6 must use the live backup");
    assert_eq!(
        v6.next_hop,
        Some(IpAddr::V6("2001:db8:98::2".parse().unwrap()))
    );
    assert_eq!(v6.neighbor_mac, Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x67]));
}

#[test]
fn floating_static_keeps_resolved_primary_preferred_v4_v6_11316() {
    let snapshot = floating_static_snapshot_11316(vec![
        reachable_neighbor_11316("ge-0-0-0", 11, "inet", "10.99.0.2", "00:11:22:33:44:61"),
        reachable_neighbor_11316("ge-0-0-1", 12, "inet", "192.0.2.1", "00:11:22:33:44:66"),
        reachable_neighbor_11316(
            "ge-0-0-0",
            11,
            "inet6",
            "2001:db8:99::2",
            "00:11:22:33:44:62",
        ),
        reachable_neighbor_11316(
            "ge-0-0-1",
            12,
            "inet6",
            "2001:db8:98::2",
            "00:11:22:33:44:67",
        ),
    ]);
    let state = build_forwarding_state(&snapshot);

    let v4 = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(v4.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(
        v4.egress_ifindex, 11,
        "resolved v4 primary remains preferred"
    );
    assert_eq!(v4.next_hop, Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2))));

    let v6 = resolve_v6(&state, "2001:db8:300::5".parse().unwrap());
    assert_eq!(v6.disposition, ForwardingDisposition::ForwardCandidate);
    assert_eq!(
        v6.egress_ifindex, 11,
        "resolved v6 primary remains preferred"
    );
    assert_eq!(
        v6.next_hop,
        Some(IpAddr::V6("2001:db8:99::2".parse().unwrap()))
    );
}

#[test]
fn floating_static_keeps_unresolved_primary_for_neighbor_resolution_v4_v6_11316() {
    let state = build_forwarding_state(&floating_static_snapshot_11316(vec![]));

    let v4 = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(v4.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(v4.egress_ifindex, 11, "v4 cold path keeps primary gateway");
    assert_eq!(v4.next_hop, Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2))));

    let v6 = resolve_v6(&state, "2001:db8:300::5".parse().unwrap());
    assert_eq!(v6.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(v6.egress_ifindex, 11, "v6 cold path keeps primary gateway");
    assert_eq!(
        v6.next_hop,
        Some(IpAddr::V6("2001:db8:99::2".parse().unwrap()))
    );
}

// ---------------------------------------------------------------------------
// #13950: same-prefix discard rows must obey preference. A less-preferred
// discard row must not shadow a preferred gateway row.
// ---------------------------------------------------------------------------

fn discard_snapshot_13950(
    rows: Vec<crate::RouteSnapshot>,
    neighbors: Vec<crate::NeighborSnapshot>,
) -> crate::ConfigSnapshot {
    let mut snapshot = base_snapshot();
    snapshot.routes = rows;
    snapshot.neighbors = neighbors;
    snapshot
}

fn discard_route_13950(destination: &str, family: &str, preference: i32) -> crate::RouteSnapshot {
    crate::RouteSnapshot {
        table: if family == "inet" {
            "inet.0".into()
        } else {
            "inet6.0".into()
        },
        family: family.into(),
        destination: destination.into(),
        discard: true,
        preference,
        ..Default::default()
    }
}

/// A preferred ARP-drivable gateway must not be shadowed by a
/// less-preferred discard, for both address families.
///
/// FAIL-ON-REVERT: `select_v*_route` returns DiscardRoute on encountering
/// the discard row even though the preferred gateway is the cold-path fallback.
#[test]
fn less_preferred_discard_does_not_shadow_drivable_gateway_13950() {
    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![
            v4_route("203.0.113.0/24", vec!["10.99.0.2"], 5),
            discard_route_13950("203.0.113.0/24", "inet", 10),
            v6_route("2001:db8:300::/48", vec!["2001:db8:99::2"], 5),
            discard_route_13950("2001:db8:300::/48", "inet6", 10),
        ],
        vec![
            reachable_neighbor_11316("ge-0-0-0", 11, "inet", "10.99.0.2", "00:11:22:33:44:61"),
            reachable_neighbor_11316(
                "ge-0-0-0",
                11,
                "inet6",
                "2001:db8:99::2",
                "00:11:22:33:44:62",
            ),
        ],
    ));

    let v4 = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(
        v4.disposition,
        ForwardingDisposition::ForwardCandidate,
        "v4: less-preferred discard must not shadow the preferred live gateway"
    );
    assert_eq!(v4.egress_ifindex, 11);
    assert_eq!(v4.next_hop, Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2))));

    let v6 = resolve_v6(&state, "2001:db8:300::5".parse().unwrap());
    assert_eq!(
        v6.disposition,
        ForwardingDisposition::ForwardCandidate,
        "v6: less-preferred discard must not shadow the preferred live gateway"
    );
    assert_eq!(v6.egress_ifindex, 11);
    assert_eq!(
        v6.next_hop,
        Some(IpAddr::V6("2001:db8:99::2".parse().unwrap()))
    );
}

/// A discard row at the preferred preference still wins over a less-preferred
/// gateway, for both address families.
#[test]
fn preferred_discard_still_wins_13950() {
    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![
            discard_route_13950("203.0.113.0/24", "inet", 5),
            v4_route("203.0.113.0/24", vec!["10.99.0.2"], 10),
            discard_route_13950("2001:db8:300::/48", "inet6", 5),
            v6_route("2001:db8:300::/48", vec!["2001:db8:99::2"], 10),
        ],
        vec![
            reachable_neighbor_11316("ge-0-0-0", 11, "inet", "10.99.0.2", "00:11:22:33:44:61"),
            reachable_neighbor_11316(
                "ge-0-0-0",
                11,
                "inet6",
                "2001:db8:99::2",
                "00:11:22:33:44:62",
            ),
        ],
    ));

    let v4 = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(v4.disposition, ForwardingDisposition::DiscardRoute);
    assert_eq!(v4.egress_ifindex, 0);

    let v6 = resolve_v6(&state, "2001:db8:300::5".parse().unwrap());
    assert_eq!(v6.disposition, ForwardingDisposition::DiscardRoute);
    assert_eq!(v6.egress_ifindex, 0);
}

/// A discard-only prefix remains a discard in both address families.
#[test]
fn discard_only_route_discards_13950() {
    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![
            discard_route_13950("203.0.113.0/24", "inet", 10),
            discard_route_13950("2001:db8:300::/48", "inet6", 10),
        ],
        vec![],
    ));

    assert_eq!(
        resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5)).disposition,
        ForwardingDisposition::DiscardRoute
    );
    assert_eq!(
        resolve_v6(&state, "2001:db8:300::5".parse().unwrap()).disposition,
        ForwardingDisposition::DiscardRoute
    );
}

/// Without a resolved gateway, its preferred drivable row remains selected
/// so ARP/NDP can resolve it instead of choosing the less-preferred discard.
#[test]
fn less_preferred_discard_does_not_shadow_unresolved_gateway_13950() {
    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![
            v4_route("203.0.113.0/24", vec!["10.99.0.2"], 5),
            discard_route_13950("203.0.113.0/24", "inet", 10),
            v6_route("2001:db8:300::/48", vec!["2001:db8:99::2"], 5),
            discard_route_13950("2001:db8:300::/48", "inet6", 10),
        ],
        vec![],
    ));

    let v4 = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(v4.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(v4.egress_ifindex, 11);
    assert_eq!(v4.next_hop, Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2))));

    let v6 = resolve_v6(&state, "2001:db8:300::5".parse().unwrap());
    assert_eq!(v6.disposition, ForwardingDisposition::MissingNeighbor);
    assert_eq!(v6.egress_ifindex, 11);
    assert_eq!(
        v6.next_hop,
        Some(IpAddr::V6("2001:db8:99::2".parse().unwrap()))
    );
}

/// A gateway row without a usable next-hop must not suppress a later discard.
/// This is especially important for IPv6 recursive link-local next-hops, which
/// are intentionally retained without an output ifindex.
#[test]
fn nondrivable_gateway_does_not_suppress_discard_13950() {
    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![
            v4_route("203.0.113.0/24", vec!["198.18.0.1"], 5),
            discard_route_13950("203.0.113.0/24", "inet", 10),
            v6_route("2001:db8:300::/48", vec!["fe80::2"], 5),
            discard_route_13950("2001:db8:300::/48", "inet6", 10),
        ],
        vec![],
    ));

    assert_eq!(
        resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5)).disposition,
        ForwardingDisposition::DiscardRoute,
        "an empty gateway row must not suppress a later discard"
    );
    assert_eq!(
        resolve_v6(&state, "2001:db8:300::5".parse().unwrap()).disposition,
        ForwardingDisposition::DiscardRoute,
        "a zero-ifindex link-local gateway must not suppress a later discard"
    );
}

// ---------------------------------------------------------------------------
// #15098: `RouteEntry.reject` must be a terminal FIB producer. Pre-fix,
// `select_v*_route` checked only `discard`, so a reject row with no
// next-hop fell to NoRoute (losing the ICMP unreachable) and a reject row
// carrying a next-hop was forwarded. A next-table leak whose target LPM
// is a reject route forwarded for the same reason.
// ---------------------------------------------------------------------------

fn reject_route_15098(destination: &str, family: &str, preference: i32) -> crate::RouteSnapshot {
    crate::RouteSnapshot {
        table: if family == "inet" {
            "inet.0".into()
        } else {
            "inet6.0".into()
        },
        family: family.into(),
        destination: destination.into(),
        reject: true,
        preference,
        ..Default::default()
    }
}

/// Reject-only rows (no next-hop) resolve RejectRoute, not NoRoute, in
/// both families. FAIL-ON-REVERT: pre-fix this is NoRoute with egress 0.
#[test]
fn reject_only_route_rejects_v4_v6_15098() {
    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![
            reject_route_15098("203.0.113.0/24", "inet", 10),
            reject_route_15098("2001:db8:300::/48", "inet6", 10),
        ],
        vec![],
    ));
    let v4 = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(v4.disposition, ForwardingDisposition::RejectRoute);
    assert_eq!(v4.egress_ifindex, 0);
    let v6 = resolve_v6(&state, "2001:db8:300::5".parse().unwrap());
    assert_eq!(v6.disposition, ForwardingDisposition::RejectRoute);
    assert_eq!(v6.egress_ifindex, 0);
}

/// A reject row carrying a (stale / Go-emitted) next-hop must still
/// reject, never forward through that next-hop. FAIL-ON-REVERT: pre-fix
/// the live gateway makes this ForwardCandidate.
#[test]
fn reject_with_next_hop_still_rejects_v4_v6_15098() {
    let mut v4_reject = v4_route("203.0.113.0/24", vec!["10.99.0.2"], 5);
    v4_reject.reject = true;
    let mut v6_reject = v6_route("2001:db8:300::/48", vec!["2001:db8:99::2"], 5);
    v6_reject.reject = true;
    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![v4_reject, v6_reject],
        vec![
            reachable_neighbor_11316("ge-0-0-0", 11, "inet", "10.99.0.2", "00:11:22:33:44:61"),
            reachable_neighbor_11316(
                "ge-0-0-0",
                11,
                "inet6",
                "2001:db8:99::2",
                "00:11:22:33:44:62",
            ),
        ],
    ));
    assert_eq!(
        resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5)).disposition,
        ForwardingDisposition::RejectRoute,
        "v4 reject+next-hop must reject, not forward"
    );
    assert_eq!(
        resolve_v6(&state, "2001:db8:300::5".parse().unwrap()).disposition,
        ForwardingDisposition::RejectRoute,
        "v6 reject+next-hop must reject, not forward"
    );
}

/// A next-table leak whose target-table LPM is a reject route must
/// surface RejectRoute (terminal, not a leak miss), in both families.
/// FAIL-ON-REVERT: pre-fix the target resolves NoRoute, the leak walk
/// treats it as a miss, and the packet falls through / forwards.
#[test]
fn leak_into_reject_target_rejects_v4_v6_15098() {
    let mut snap = base_snapshot();
    let mut v4_target = reject_route_15098("10.7.0.0/16", "inet", 5);
    v4_target.table = "other.inet.0".into();
    let mut v6_target = reject_route_15098("2001:db8:700::/48", "inet6", 5);
    v6_target.table = "other.inet6.0".into();
    snap.routes = vec![
        crate::RouteSnapshot {
            next_table: "other.inet.0".into(),
            mtu: 0,
            ..v4_route("10.7.0.0/16", vec![], 5)
        },
        v4_target,
        crate::RouteSnapshot {
            next_table: "other.inet6.0".into(),
            mtu: 0,
            ..v6_route("2001:db8:700::/48", vec![], 5)
        },
        v6_target,
    ];
    let state = build_forwarding_state(&snap);
    assert_eq!(
        resolve_v4(&state, Ipv4Addr::new(10, 7, 1, 2)).disposition,
        ForwardingDisposition::RejectRoute,
        "v4 leak into a reject LPM must reject"
    );
    assert_eq!(
        resolve_v6(&state, "2001:db8:700::5".parse().unwrap()).disposition,
        ForwardingDisposition::RejectRoute,
        "v6 leak into a reject LPM must reject"
    );
}

/// Control: discard stays DiscardRoute (silent), and a preferred drivable
/// gateway is not shadowed by a less-preferred reject row — the #13950
/// preference gate applies to reject exactly as to discard.
#[test]
fn reject_controls_discard_and_preference_15098() {
    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![
            discard_route_13950("203.0.113.0/24", "inet", 10),
            discard_route_13950("2001:db8:300::/48", "inet6", 10),
        ],
        vec![],
    ));
    assert_eq!(
        resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5)).disposition,
        ForwardingDisposition::DiscardRoute
    );
    assert_eq!(
        resolve_v6(&state, "2001:db8:300::5".parse().unwrap()).disposition,
        ForwardingDisposition::DiscardRoute
    );

    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![
            v4_route("203.0.113.0/24", vec!["10.99.0.2"], 5),
            reject_route_15098("203.0.113.0/24", "inet", 10),
            v6_route("2001:db8:300::/48", vec!["2001:db8:99::2"], 5),
            reject_route_15098("2001:db8:300::/48", "inet6", 10),
        ],
        vec![
            reachable_neighbor_11316("ge-0-0-0", 11, "inet", "10.99.0.2", "00:11:22:33:44:61"),
            reachable_neighbor_11316(
                "ge-0-0-0",
                11,
                "inet6",
                "2001:db8:99::2",
                "00:11:22:33:44:62",
            ),
        ],
    ));
    assert_eq!(
        resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 5)).disposition,
        ForwardingDisposition::ForwardCandidate,
        "v4: less-preferred reject must not shadow the preferred live gateway"
    );
    assert_eq!(
        resolve_v6(&state, "2001:db8:300::5".parse().unwrap()).disposition,
        ForwardingDisposition::ForwardCandidate,
        "v6: less-preferred reject must not shadow the preferred live gateway"
    );
}

/// #19270 parity cell: `routing-options generate route 0.0.0.0/0 discard`
/// (and IPv6 `::/0`) publishes at Junos default preference 130 (never 0),
/// so a same-prefix static route at preference 5 resolves ForwardCandidate
/// instead of discarding. Conversely, when the generate route is preferred
/// over a floating static (130 < 200), the discard wins; raising the generate
/// route's explicit preference above the floating static (210 > 200) lets the
/// floating static forward again. More-specific generate routes still beat a
/// less-specific default via LPM.
#[test]
fn generate_route_default_130_loses_to_same_prefix_static_5_19270() {
    let neighbors = vec![
        reachable_neighbor_11316("ge-0-0-0", 11, "inet", "10.99.0.2", "00:11:22:33:44:61"),
        reachable_neighbor_11316(
            "ge-0-0-0",
            11,
            "inet6",
            "2001:db8:99::2",
            "00:11:22:33:44:62",
        ),
    ];

    // 1) Same-prefix generate discard (130) alongside static default (5),
    //    listed discard-first to prove preference — not insertion order — decides.
    let state = build_forwarding_state(&discard_snapshot_13950(
        vec![
            discard_route_13950("0.0.0.0/0", "inet", 130),
            v4_route("0.0.0.0/0", vec!["10.99.0.2"], 5),
            discard_route_13950("::/0", "inet6", 130),
            v6_route("::/0", vec!["2001:db8:99::2"], 5),
            // More-specific aggregate at 130 still wins via LPM over /0 static at 5.
            discard_route_13950("198.51.100.0/24", "inet", 130),
            discard_route_13950("2001:db8:dead::/48", "inet6", 130),
        ],
        neighbors.clone(),
    ));

    let v4 = resolve_v4(&state, Ipv4Addr::new(203, 0, 113, 55));
    assert_eq!(
        v4.disposition,
        ForwardingDisposition::ForwardCandidate,
        "v4: static default (pref 5) must beat same-prefix generate discard (pref 130)"
    );
    assert_eq!(v4.egress_ifindex, 11);
    assert_eq!(v4.next_hop, Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2))));

    let v6 = resolve_v6(&state, "2001:db8:1234::1".parse().unwrap());
    assert_eq!(
        v6.disposition,
        ForwardingDisposition::ForwardCandidate,
        "v6: static default (pref 5) must beat same-prefix generate discard (pref 130)"
    );
    assert_eq!(v6.egress_ifindex, 11);
    assert_eq!(
        v6.next_hop,
        Some(IpAddr::V6("2001:db8:99::2".parse().unwrap()))
    );

    assert_eq!(
        resolve_v4(&state, Ipv4Addr::new(198, 51, 100, 7)).disposition,
        ForwardingDisposition::DiscardRoute,
        "v4: more-specific generate discard must still win LPM over static /0"
    );
    assert_eq!(
        resolve_v6(&state, "2001:db8:dead::7".parse().unwrap()).disposition,
        ForwardingDisposition::DiscardRoute,
        "v6: more-specific generate discard must still win LPM over static ::/0"
    );

    // 2) Control: floating route at 200 loses to default generate discard (130),
    //    and wins once the generate route carries explicit preference 210.
    let gen_wins = build_forwarding_state(&discard_snapshot_13950(
        vec![
            v4_route("0.0.0.0/0", vec!["10.99.0.2"], 200),
            discard_route_13950("0.0.0.0/0", "inet", 130),
            v6_route("::/0", vec!["2001:db8:99::2"], 200),
            discard_route_13950("::/0", "inet6", 130),
        ],
        neighbors.clone(),
    ));
    assert_eq!(
        resolve_v4(&gen_wins, Ipv4Addr::new(203, 0, 113, 55)).disposition,
        ForwardingDisposition::DiscardRoute,
        "v4: generate discard (130) must outrank floating route (200)"
    );
    assert_eq!(
        resolve_v6(&gen_wins, "2001:db8:1234::1".parse().unwrap()).disposition,
        ForwardingDisposition::DiscardRoute,
        "v6: generate discard (130) must outrank floating route (200)"
    );

    let float_wins = build_forwarding_state(&discard_snapshot_13950(
        vec![
            discard_route_13950("0.0.0.0/0", "inet", 210),
            v4_route("0.0.0.0/0", vec!["10.99.0.2"], 200),
            discard_route_13950("::/0", "inet6", 210),
            v6_route("::/0", vec!["2001:db8:99::2"], 200),
        ],
        neighbors,
    ));
    assert_eq!(
        resolve_v4(&float_wins, Ipv4Addr::new(203, 0, 113, 55)).disposition,
        ForwardingDisposition::ForwardCandidate,
        "v4: explicit generate preference 210 must yield to route at preference 200"
    );
    assert_eq!(
        resolve_v6(&float_wins, "2001:db8:1234::1".parse().unwrap()).disposition,
        ForwardingDisposition::ForwardCandidate,
        "v6: explicit generate preference 210 must yield to route at preference 200"
    );
}
