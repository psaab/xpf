//! #20078: genuine non-permanent neighbor MAC move must converge lookup to the
//! newly resolved dynamic MAC `G2` after the 5 s held-MAC verification window
//! even when the manager-installed static row still holds the dead MAC `G` and
//! Go suppresses re-pushes. Permanent rows and live held peers remain protected.

use super::*;
use crate::afxdp::neighbor::{
    handle_refused_probe_with_solicit, sweep_refused_probe_verifications,
    REFUSED_PROBE_VERIFY_WINDOW_NS,
};
use std::sync::atomic::AtomicU64;

const IFIDX: i32 = 22;
const GW_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1));
const MAC_G: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
const MAC_G2: [u8; 6] = [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

#[test]
fn genuine_mac_move_converges_past_fenced_static_row_without_go_repush_20078() {
    let key = (IFIDX, GW_IP);
    let mut forwarding = ForwardingState::default();
    forwarding.neighbors.insert(key, NeighborEntry { mac: MAC_G });

    let dynamic = Arc::new(ShardedNeighborMap::new());
    dynamic.insert(key, NeighborEntry { mac: MAC_G });

    // Step 1: Go sends candidate G2; the fence retains G in forwarding.neighbors
    // while Go records G2 as applied and suppresses future identical pushes.
    let fenced = crate::afxdp::forwarding_build::fenced_neighbor_mac(
        Some(&forwarding),
        Some(&dynamic),
        key,
        MAC_G2,
        false,
    );
    assert_eq!(fenced, MAC_G, "pre-verification candidate must be fenced");
    assert_eq!(
        crate::afxdp::forwarding::lookup_neighbor_entry(&forwarding, Some(&dynamic), IFIDX, GW_IP)
            .map(|e| e.mac),
        Some(MAC_G)
    );

    // Step 2: Start held-MAC verification at t0; old MAC G is silent (genuine move).
    let t0 = 10_000_000_000u64;
    let solicit = |_: i32, _: IpAddr, _: [u8; 6]| true;
    assert!(!handle_refused_probe_with_solicit(
        &dynamic, key, MAC_G, t0, false, &solicit
    ));

    // Step 3: Sweep after the 5 s verification window; on_drop learns G2 via GETNEIGH.
    let epoch_before = dynamic.mac_change_epoch_for(&key);
    let neigh_gen = AtomicU64::new(1);
    let on_drop = |k: (i32, IpAddr), _now: u64| {
        dynamic.insert(k, NeighborEntry { mac: MAC_G2 });
    };
    sweep_refused_probe_verifications(
        &dynamic,
        &neigh_gen,
        t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000,
        false,
        &solicit,
        &on_drop,
    );

    // forwarding.neighbors STILL carries the stale static G (Go never re-pushed).
    assert_eq!(forwarding.neighbors.get(&key).map(|e| e.mac), Some(MAC_G));
    // Yet lookup_neighbor_entry MUST converge immediately to G2!
    assert_eq!(
        crate::afxdp::forwarding::lookup_neighbor_entry(&forwarding, Some(&dynamic), IFIDX, GW_IP)
            .map(|e| e.mac),
        Some(MAC_G2),
        "lookup must bypass verified-dead non-permanent static row G and return dynamic G2"
    );
    assert_ne!(
        dynamic.mac_change_epoch_for(&key),
        epoch_before,
        "verified drop must advance shard epoch so cached flows invalidate dead MAC G"
    );
    // And a later snapshot/manager push carrying G2 is accepted cleanly.
    let fenced_after = crate::afxdp::forwarding_build::fenced_neighbor_mac(
        Some(&forwarding),
        Some(&dynamic),
        key,
        MAC_G2,
        false,
    );
    assert_eq!(fenced_after, MAC_G2);
}

#[test]
fn permanent_static_row_remains_authoritative_despite_verified_drop_20078() {
    let key = (IFIDX, GW_IP);
    let mut forwarding = ForwardingState::default();
    forwarding.neighbors.insert(key, NeighborEntry { mac: MAC_G });
    forwarding.parity.permanent_neighbors.insert(key);

    let dynamic = Arc::new(ShardedNeighborMap::new());
    dynamic.record_verified_dropped_mac(key, MAC_G);
    dynamic.insert(key, NeighborEntry { mac: MAC_G2 });

    assert_eq!(
        crate::afxdp::forwarding::lookup_neighbor_entry(&forwarding, Some(&dynamic), IFIDX, GW_IP)
            .map(|e| e.mac),
        Some(MAC_G),
        "permanent static ARP/ND entry must never be bypassed"
    );
}

#[test]
fn restored_static_neighbor_clears_verified_drop_tombstone_20078() {
    let key = (IFIDX, GW_IP);

    // Path 1: authoritative/RX/XSK re-confirmation of dead MAC G clears tombstone.
    let mut forwarding = ForwardingState::default();
    forwarding.neighbors.insert(key, NeighborEntry { mac: MAC_G });
    let dynamic = Arc::new(ShardedNeighborMap::new());
    dynamic.record_verified_dropped_mac(key, MAC_G);
    assert!(dynamic.is_verified_dropped_mac(&key, MAC_G));
    assert_eq!(
        crate::afxdp::forwarding::lookup_neighbor_entry(&forwarding, Some(&dynamic), IFIDX, GW_IP),
        None,
        "verified-dead non-permanent static row G is bypassed while dead"
    );
    // Re-confirm G via RX learn path (simulating host returning to original MAC G).
    assert!(dynamic.learn_pair_if_absent_or_same_at(&[key], NeighborEntry { mac: MAC_G }, 1_000));
    assert!(
        !dynamic.is_verified_dropped_mac(&key, MAC_G),
        "re-confirming dead MAC G must clear its tombstone"
    );
    assert_eq!(
        crate::afxdp::forwarding::lookup_neighbor_entry(&forwarding, Some(&dynamic), IFIDX, GW_IP)
            .map(|e| e.mac),
        Some(MAC_G),
        "restored MAC G must be returned by lookup_neighbor_entry"
    );

    // Path 2: config snapshot restoring static neighbor G clears tombstone.
    let mut coord = Coordinator::new();
    coord.neighbors.dynamic.record_verified_dropped_mac(key, MAC_G);
    assert!(coord.neighbors.dynamic.is_verified_dropped_mac(&key, MAC_G));
    assert!(coord.apply_manager_neighbors(false, 1, &[(IFIDX, GW_IP, NeighborEntry { mac: MAC_G })]));
    assert!(
        !coord.neighbors.dynamic.is_verified_dropped_mac(&key, MAC_G),
        "manager push restoring static neighbor G must clear its tombstone"
    );
    assert_eq!(
        crate::afxdp::forwarding::lookup_neighbor_entry(
            &coord.forwarding,
            Some(&coord.neighbors.dynamic),
            IFIDX,
            GW_IP
        )
        .map(|e| e.mac),
        Some(MAC_G),
        "lookup must return restored static neighbor G after manager push"
    );

    // Path 3: config snapshot populate_neighbors restoring static G clears tombstone.
    let prev = ForwardingState::default();
    let dyn3 = Arc::new(ShardedNeighborMap::new());
    dyn3.record_verified_dropped_mac(key, MAC_G);
    let snap = crate::protocol::ConfigSnapshot {
        neighbors: vec![crate::protocol::NeighborSnapshot {
            interface: "ge-0/0/1".into(),
            ifindex: IFIDX,
            family: "inet".into(),
            ip: "172.16.80.1".into(),
            mac: "00:11:22:33:44:55".into(),
            state: "reachable".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let policy_counters = crate::policy::PolicyCounterStore::default();
    let nat_counters = crate::nat::NatCounterStore::default();
    let next = build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &snap,
        &policy_counters,
        &nat_counters,
        Some(&prev),
        Some(&dyn3),
    )
    .expect("snapshot restoring static G must build");
    assert!(
        !dyn3.is_verified_dropped_mac(&key, MAC_G),
        "config snapshot restoring static G must clear its verified-drop tombstone"
    );
    assert_eq!(
        crate::afxdp::forwarding::lookup_neighbor_entry(&next, Some(&dyn3), IFIDX, GW_IP)
            .map(|e| e.mac),
        Some(MAC_G),
        "lookup must return restored static neighbor G after snapshot build"
    );
}
