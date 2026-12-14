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
