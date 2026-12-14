//! Unit tests for `#19810` incremental live `sync_mpls_routes` LFIB updates.

use super::{Coordinator, build_forwarding_state};
use crate::mpls::MplsAction;
use crate::protocol::{
    ConfigSnapshot, InterfaceAddressSnapshot, InterfaceSnapshot, MplsConfigSnapshot,
    MplsImpositionRouteSnapshot, MplsLabelRouteSnapshot, NeighborSnapshot,
};

fn test_mpls_snapshot_19810() -> ConfigSnapshot {
    ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0.0".into(),
                linux_name: "eth0".into(),
                ifindex: 10,
                parent_ifindex: 10,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:10".into(),
                family_mpls: true,
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.0.0.1/24".into(),
                    scope: 0,
                    primary: true,
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/1.0".into(),
                linux_name: "eth1".into(),
                ifindex: 11,
                parent_ifindex: 11,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:11".into(),
                family_mpls: true,
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.0.1.1/24".into(),
                    scope: 0,
                    primary: true,
                }],
                ..Default::default()
            },
        ],
        neighbors: vec![
            NeighborSnapshot {
                ifindex: 10,
                ip: "10.0.0.2".into(),
                mac: "02:00:00:00:00:20".into(),
                state: "reachable".into(),
                family: "inet".into(),
                ..Default::default()
            },
            NeighborSnapshot {
                ifindex: 11,
                ip: "10.0.1.2".into(),
                mac: "02:00:00:00:00:21".into(),
                state: "reachable".into(),
                family: "inet".into(),
                ..Default::default()
            },
        ],
        mpls: Some(MplsConfigSnapshot {
            enabled_interfaces: vec!["ge-0/0/0.0".into(), "ge-0/0/1.0".into()],
            label_routes: vec![MplsLabelRouteSnapshot {
                in_label: 100,
                action: "swap".into(),
                out_labels: vec![200],
                next_hops: vec!["10.0.0.2".into()],
                egress_interfaces: vec!["ge-0/0/0.0".into()],
                source: "static".into(),
                ..Default::default()
            }],
            imposition_routes: vec![MplsImpositionRouteSnapshot {
                table: "inet.0".into(),
                destination: "198.51.100.0/24".into(),
                next_hop: "10.0.0.2".into(),
                egress_interface: "ge-0/0/0.0".into(),
                out_labels: vec![900],
                ttl_mode: "uniform".into(),
                ..Default::default()
            }],
        }),
        ..Default::default()
    }
}

#[test]
fn sync_mpls_routes_add_replace_withdraw_precedence_and_counters_19810() {
    let mut coord = Coordinator::new();
    let snap = test_mpls_snapshot_19810();
    coord.forwarding = build_forwarding_state(&snap);
    coord.publish_runtime_view();

    // Seed counters on static label 100 and aggregate counter before dynamic sync.
    coord
        .forwarding
        .mpls
        .lookup(100, true)
        .unwrap()
        .counters
        .record(128);
    coord.forwarding.mpls.stats.switched_packets.add(5);

    // 1. Add dynamic LDP route 700 AND a conflicting dynamic route for static label 100.
    // Static 100 (swap->200) MUST win over dynamic 100 (swap->999); dynamic 700 MUST install!
    coord.sync_mpls_routes(
        Some(&snap),
        &[
            MplsLabelRouteSnapshot {
                in_label: 100,
                action: "swap".into(),
                out_labels: vec![999],
                next_hops: vec!["10.0.1.2".into()],
                egress_interfaces: vec!["ge-0/0/1.0".into()],
                source: "ldp".into(),
                ..Default::default()
            },
            MplsLabelRouteSnapshot {
                in_label: 700,
                action: "swap".into(),
                out_labels: vec![701],
                next_hops: vec!["10.0.0.2".into()],
                egress_interfaces: vec!["ge-0/0/0.0".into()],
                source: "ldp".into(),
                ..Default::default()
            },
        ],
    );

    assert!(coord.forwarding.has_mpls);
    assert!(
        coord.forwarding.mpls.has_imposition,
        "imposition routes must survive sync_mpls_routes"
    );
    let status1 = coord
        .mpls_status_snapshot()
        .expect("published RuntimeView must project MplsStatusSnapshot");
    assert_eq!(status1.switched_packets, 5);
    assert_eq!(status1.labels.len(), 2);
    assert_eq!(status1.labels[0].in_label, 100);
    assert_eq!(status1.labels[0].source, "static");
    assert_eq!(status1.labels[0].out_labels, vec![200]);
    assert_eq!(status1.labels[0].packets, 1);
    assert_eq!(status1.labels[0].bytes, 128);
    assert_eq!(status1.labels[1].in_label, 700);
    assert_eq!(status1.labels[1].source, "ldp");
    assert_eq!(status1.labels[1].out_labels, vec![701]);

    // Record traffic on dynamic label 700 to verify per-label counter survives replace.
    coord
        .forwarding
        .mpls
        .lookup(700, true)
        .expect("dynamic label 700 present")
        .counters
        .record(256);

    // 2. Replace dynamic label 700 (out_label 701 -> 702 via eth1) and verify counter survives!
    coord.sync_mpls_routes(
        Some(&snap),
        &[MplsLabelRouteSnapshot {
            in_label: 700,
            action: "swap".into(),
            out_labels: vec![702],
            next_hops: vec!["10.0.1.2".into()],
            egress_interfaces: vec!["ge-0/0/1.0".into()],
            source: "ldp".into(),
            ..Default::default()
        }],
    );
    let e700 = coord
        .forwarding
        .mpls
        .lookup(700, true)
        .expect("replaced dynamic label 700 present");
    assert_eq!(
        e700.counters.snapshot(),
        (1, 256),
        "per-label counter must survive replace"
    );
    match &e700.action {
        MplsAction::Swap { paths, .. } => {
            assert_eq!(paths[0].out_labels.as_slice(), &[702]);
            assert_eq!(paths[0].egress_ifindex, 11);
        }
        other => panic!("expected replaced Swap 702 on label 700, got {:?}", other),
    }

    // 3. Withdraw all dynamic routes -> label 700 removed, static label 100 + counters preserved!
    coord.sync_mpls_routes(Some(&snap), &[]);
    assert!(
        coord.forwarding.mpls.lookup(700, true).is_none(),
        "withdrawn dynamic label 700 must be gone"
    );
    let status3 = coord
        .mpls_status_snapshot()
        .expect("published RuntimeView must still project static MplsStatusSnapshot");
    assert_eq!(status3.labels.len(), 1);
    assert_eq!(status3.labels[0].in_label, 100);
    assert_eq!(status3.labels[0].packets, 1);
    assert_eq!(status3.labels[0].bytes, 128);
    assert_eq!(status3.switched_packets, 5);
}

#[test]
fn sync_mpls_routes_survives_partial_snapshot_and_strict_static_precedence_19810() {
    use super::forwarding_build::build_forwarding_state_with_policy_counters_and_previous;
    use crate::policy::PolicyCounterStore;

    let mut coord = Coordinator::new();
    let mut snap = test_mpls_snapshot_19810();
    // Add a static Pop label 200 (BoS=1 only) AND an unresolved static Swap label 300.
    snap.mpls
        .as_mut()
        .unwrap()
        .label_routes
        .push(MplsLabelRouteSnapshot {
            in_label: 200,
            action: "pop".into(),
            payload: "ipv4".into(),
            source: "static".into(),
            ..Default::default()
        });
    snap.mpls
        .as_mut()
        .unwrap()
        .label_routes
        .push(MplsLabelRouteSnapshot {
            in_label: 300,
            action: "swap".into(),
            out_labels: vec![301],
            next_hops: vec!["192.0.2.99".into()],
            egress_interfaces: vec!["ge-0/0/9.0".into()], // intentionally unresolved
            source: "static".into(),
            ..Default::default()
        });

    coord.forwarding = build_forwarding_state(&snap);
    coord.publish_runtime_view();

    // Sync dynamic routes colliding with static Pop 200, unresolved static 300, and fresh dynamic 750.
    coord.sync_mpls_routes(
        Some(&snap),
        &[
            MplsLabelRouteSnapshot {
                in_label: 200,
                action: "swap".into(),
                out_labels: vec![299],
                next_hops: vec!["10.0.0.2".into()],
                egress_interfaces: vec!["ge-0/0/0.0".into()],
                source: "ldp".into(),
                ..Default::default()
            },
            MplsLabelRouteSnapshot {
                in_label: 300,
                action: "swap".into(),
                out_labels: vec![399],
                next_hops: vec!["10.0.0.2".into()],
                egress_interfaces: vec!["ge-0/0/0.0".into()],
                source: "ldp".into(),
                ..Default::default()
            },
            MplsLabelRouteSnapshot {
                in_label: 750,
                action: "swap".into(),
                out_labels: vec![751],
                next_hops: vec!["10.0.0.2".into()],
                egress_interfaces: vec!["ge-0/0/0.0".into()],
                source: "ldp".into(),
                ..Default::default()
            },
        ],
    );

    // 1. Static Pop 200 must NOT leave stale BoS=0 Swap entry from dynamic 200.
    assert!(matches!(
        coord.forwarding.mpls.lookup(200, true).map(|e| &e.action),
        Some(MplsAction::Pop { .. })
    ));
    assert!(
        coord.forwarding.mpls.lookup(200, false).is_none(),
        "static Pop 200 must not leak BoS=0 slot from colliding dynamic Swap"
    );

    // 2. Unresolved static label 300 must NOT be defeated by dynamic label 300.
    assert!(
        coord.forwarding.mpls.lookup(300, true).is_none(),
        "unresolved static label 300 must block dynamic takeover"
    );

    // 3. Subsequent partial apply_snapshot (without dynamic 750 in snap.mpls) MUST retain live dynamic 750!
    let rebuilt = build_forwarding_state_with_policy_counters_and_previous(
        &snap,
        &PolicyCounterStore::default(),
        &crate::nat::NatCounterStore::default(),
        Some(&coord.forwarding),
    )
    .expect("rebuild forwarding state");
    assert!(
        rebuilt.mpls.lookup(750, true).is_some(),
        "apply_snapshot after sync_mpls_routes must preserve live dynamic label 750"
    );
    assert!(rebuilt.mpls.lookup(200, false).is_none());
    assert!(rebuilt.mpls.lookup(300, true).is_none());

    // 4. Unconfigured MPLS snapshot clears live dynamic routes and refuses sync_mpls_routes activation.
    let non_mpls_snap = ConfigSnapshot::default();
    let cleared = build_forwarding_state_with_policy_counters_and_previous(
        &non_mpls_snap,
        &PolicyCounterStore::default(),
        &crate::nat::NatCounterStore::default(),
        Some(&rebuilt),
    )
    .expect("rebuild non-mpls forwarding state");
    assert!(!cleared.has_mpls);
    coord.forwarding = cleared;
    coord.publish_runtime_view();
    coord.sync_mpls_routes(
        Some(&non_mpls_snap),
        &[MplsLabelRouteSnapshot {
            in_label: 888,
            action: "pop".into(),
            source: "ldp".into(),
            ..Default::default()
        }],
    );
    assert!(
        !coord.forwarding.has_mpls,
        "sync_mpls_routes must not arm has_mpls when MPLS is unconfigured"
    );
    assert!(coord.forwarding.mpls.lookup(888, true).is_none());
}
