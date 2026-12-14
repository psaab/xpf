//! Unit tests for `#19809` locally learned AF_XDP bridge MAC filtering & aging.

use super::fib::{L2Endpoint, ShardedL2Fib};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn evpn_local_fdb_filters_dynamic_local_and_bounds_19809() {
    let fib = ShardedL2Fib::new();
    fib.set_domain_limits(1, 64, 10_000_000_000); // 10s aging

    let local_ep = L2Endpoint::LocalPort {
        ifindex: 10,
        bind_ifindex: 10,
        vlan_id: 100,
        redundancy_group: 1,
        split_horizon_group: 0,
    };
    let remote_ep = L2Endpoint::RemoteVtep {
        vni: 10100,
        vtep_ip: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        split_horizon_group: 1,
        redundancy_group: 0,
    };
    let bvi_ep = L2Endpoint::Bvi { irb_ifindex: 60100 };

    // Dynamic local MACs (fresh).
    let mac1 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
    let mac2 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
    let mac3 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x03];
    // Aged-out dynamic local MAC.
    let mac_aged = [0x02, 0x11, 0x22, 0x33, 0x44, 0x04];
    // Static local MAC, BVI MAC, dynamic remote VTEP MAC, static EVPN remote MAC.
    let mac_static = [0x02, 0x11, 0x22, 0x33, 0x44, 0x05];
    let mac_bvi = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x01];
    let mac_remote_dyn = [0x02, 0x11, 0x22, 0x33, 0x44, 0x06];
    let mac_remote_evpn = [0x02, 0x11, 0x22, 0x33, 0x44, 0x07];

    fib.learn(1, mac1, local_ep, 20_000_000_000);
    fib.learn(1, mac2, local_ep, 22_000_000_000);
    fib.learn(1, mac3, local_ep, 25_000_000_000);
    fib.learn(1, mac_aged, local_ep, 5_000_000_000);
    fib.insert_static(1, mac_static, local_ep, 25_000_000_000);
    fib.insert_static(1, mac_bvi, bvi_ep, 25_000_000_000);
    fib.learn(1, mac_remote_dyn, remote_ep, 25_000_000_000);
    fib.insert_static(1, mac_remote_evpn, remote_ep, 25_000_000_000);

    // At t=26s: mac_aged elapsed=21s >= 10s -> excluded; only mac1, mac2, mac3 remain.
    let (mut all, truncated) = fib.snapshot_local_dynamic_entries(Some(1), 26_000_000_000, 0);
    all.sort_by_key(|e| (e.bd_id, e.mac));
    assert!(!truncated);
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].mac, mac1);
    assert_eq!(all[0].age_secs, 6);
    assert_eq!(all[1].mac, mac2);
    assert_eq!(all[2].mac, mac3);

    // Bounded snapshot caps deterministically and reports truncated=true.
    let (capped, truncated) = fib.snapshot_local_dynamic_entries(Some(1), 26_000_000_000, 2);
    assert!(truncated);
    assert_eq!(capped.len(), 2);
    assert_eq!(capped[0].mac, mac1);
    assert_eq!(capped[1].mac, mac2);

    // Moving mac2 to a remote VTEP removes it from local export immediately.
    fib.learn(1, mac2, remote_ep, 27_000_000_000);
    let (mut after_move, truncated) =
        fib.snapshot_local_dynamic_entries(Some(1), 27_000_000_000, 0);
    after_move.sort_by_key(|e| (e.bd_id, e.mac));
    assert!(!truncated);
    assert_eq!(after_move.len(), 2);
    assert_eq!(after_move[0].mac, mac1);
    assert_eq!(after_move[1].mac, mac3);
}

#[test]
fn evpn_remote_mac_preempted_by_local_learn_while_static_protected_19809() {
    use super::fib::L2LearnOutcome;

    let fib = ShardedL2Fib::new();
    fib.set_domain_limits(1, 64, 300_000_000_000);

    let local_ep = L2Endpoint::LocalPort {
        ifindex: 10,
        bind_ifindex: 10,
        vlan_id: 100,
        redundancy_group: 0,
        split_horizon_group: 0,
    };
    let remote_ep = L2Endpoint::RemoteVtep {
        vni: 10100,
        vtep_ip: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        split_horizon_group: 1,
        redundancy_group: 0,
    };
    let remote_ep2 = L2Endpoint::RemoteVtep {
        vni: 10100,
        vtep_ip: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 3)),
        split_horizon_group: 1,
        redundancy_group: 0,
    };
    let bvi_ep = L2Endpoint::Bvi { irb_ifindex: 60100 };

    let mac_evpn = [0x02, 0xaa, 0xbb, 0x00, 0x00, 0x10];
    let mac_static = [0x02, 0xaa, 0xbb, 0x00, 0x00, 0x11];
    let mac_bvi = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x01];

    let epoch = fib.next_static_epoch();
    assert!(fib.insert_evpn_with_epoch(1, mac_evpn, remote_ep, 1_000_000_000, epoch));
    assert!(fib.insert_static_with_epoch(1, mac_static, local_ep, 1_000_000_000, epoch));
    assert!(fib.insert_static_with_epoch(1, mac_bvi, bvi_ep, 1_000_000_000, epoch));

    // Data-plane remote VTEP learn must NOT overwrite EVPN control-plane entry.
    assert_eq!(
        fib.learn(1, mac_evpn, remote_ep2, 2_000_000_000),
        L2LearnOutcome::StaticProtected
    );
    // Operator static MAC and BVI MAC remain strictly StaticProtected against local learn.
    assert_eq!(
        fib.learn(1, mac_static, local_ep, 2_000_000_000),
        L2LearnOutcome::StaticProtected
    );
    assert_eq!(
        fib.learn(1, mac_bvi, local_ep, 2_000_000_000),
        L2LearnOutcome::StaticProtected
    );

    // Remote->local mobility: LocalPort learn preempts EVPN-imported RemoteVtep into dynamic LocalPort!
    assert_eq!(
        fib.learn(1, mac_evpn, local_ep, 3_000_000_000),
        L2LearnOutcome::Moved {
            previous: remote_ep
        }
    );
    assert_eq!(fib.lookup(1, mac_evpn), Some((local_ep, false)));
    assert_eq!(fib.dynamic_count_for_domain(1), 1);

    // Now mac_evpn is exported by snapshot_local_dynamic_entries for FRR Type-2 mobility!
    let (exported, _) = fib.snapshot_local_dynamic_entries(Some(1), 4_000_000_000, 16);
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].mac, mac_evpn);
}
