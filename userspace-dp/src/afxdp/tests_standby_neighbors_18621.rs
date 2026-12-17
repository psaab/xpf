//! #18621 tests for peer-synced standby RETH neighbor hints:
//! - `size_of::<NeighborRecord>() == 32` layout pin
//! - Zero forwarding while standby (`HAInactive` even with `PEER_SYNCED` present)
//! - 0-miss immediate takeover (`lookup_neighbor_entry` hits `PEER_SYNCED`) +
//!   `queue_warm_pass` STILL fires to solicit local ARP/ND confirmation
//! - Refusal of active RGs, `rg <= 0`, standalone (`ha_state.is_empty()`),
//!   directed broadcasts, and non-unicast MACs
//! - Local kernel/manager writes unconditionally overwrite `PEER_SYNCED`
//!   without `#19231` refusal or `#19232` GC grace, while
//!   `bulk_sync_standby_neighbors` NEVER overwrites locally confirmed entries
//! - 90 s steady-state TTL expiry and 30 s post-promotion TTL clamp & expiry

use super::forwarding::{enforce_ha_resolution_snapshot, lookup_neighbor_entry};
use super::forwarding_build::fenced_neighbor_mac;
use super::neighbor::{NeighborMsgEffect, parse_neighbor_msg_with_verify_at};
use super::sharded_neighbor::{
    MAX_STANDBY_NEIGHBORS, NeighborRecord, PEER_SYNCED_NEIGHBOR_MAX_AGE_NS,
    PEER_SYNCED_POST_PROMOTE_GRACE_NS, ShardedNeighborMap,
};
use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::mpsc;

const PEER_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
const LOCAL_MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x99];
const IFINDEX_RG1: i32 = 81;
const IFINDEX_RG2: i32 = 82;
const IFINDEX_RG0: i32 = 80;

fn standby_test_coordinator() -> (Coordinator, mpsc::Receiver<WarmItem>) {
    let mut coord = Coordinator::new();
    let (tx, rx) = mpsc::sync_channel::<WarmItem>(64);
    coord.neighbors.warm_queue = Some(tx);

    coord
        .forwarding
        .ifindex_to_name
        .insert(IFINDEX_RG1, "ge-7-0-1".to_string());
    coord.forwarding.egress.insert(
        IFINDEX_RG1,
        EgressInterface {
            bind_ifindex: IFINDEX_RG1,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            zone_id: 1,
            redundancy_group: 1,
            primary_v4: Some(Ipv4Addr::new(10, 0, 61, 1)),
            primary_v6: None,
        },
    );
    coord.forwarding.connected_v4.push(ConnectedRouteV4 {
        prefix: PrefixV4::from_net("10.0.61.0/24".parse().unwrap()),
        host: Ipv4Addr::new(10, 0, 61, 1),
        ifindex: IFINDEX_RG1,
        tunnel_endpoint_id: 0,
        table: "inet.0".to_string(),
    });
    coord
        .forwarding
        .connected_v4_directed_broadcast_neighbor_keys
        .insert((IFINDEX_RG1, Ipv4Addr::new(10, 0, 61, 255)));
    coord
        .forwarding
        .configured_iface_v4
        .insert(Ipv4Addr::new(10, 0, 61, 1));
    coord.forwarding.routes_v4.insert(
        "inet.0".to_string(),
        vec![RouteEntryV4::single(
            PrefixV4::from_net("198.51.100.0/24".parse().unwrap()),
            IFINDEX_RG1,
            0,
            Some(Ipv4Addr::new(10, 0, 61, 102)),
            false,
            String::new(),
            5,
        )],
    );

    coord
        .forwarding
        .ifindex_to_name
        .insert(IFINDEX_RG2, "ge-7-0-2".to_string());
    coord.forwarding.egress.insert(
        IFINDEX_RG2,
        EgressInterface {
            bind_ifindex: IFINDEX_RG2,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            zone_id: 2,
            redundancy_group: 2,
            primary_v4: Some(Ipv4Addr::new(172, 16, 80, 1)),
            primary_v6: None,
        },
    );

    coord
        .forwarding
        .ifindex_to_name
        .insert(IFINDEX_RG0, "ge-7-0-0".to_string());
    coord.forwarding.egress.insert(
        IFINDEX_RG0,
        EgressInterface {
            bind_ifindex: IFINDEX_RG0,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x00],
            zone_id: 3,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            primary_v6: None,
        },
    );
    (coord, rx)
}

fn build_ndmsg_v4(ifindex: i32, ip4: Ipv4Addr, lladdr: Option<[u8; 6]>, state: u16) -> Vec<u8> {
    let mut body = vec![0u8; 12];
    body[0] = libc::AF_INET as u8;
    body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    body[8..10].copy_from_slice(&state.to_ne_bytes());
    // NDA_DST (len = 4 + 4 = 8)
    body.extend_from_slice(&8u16.to_ne_bytes());
    body.extend_from_slice(&libc::NDA_DST.to_ne_bytes());
    body.extend_from_slice(&ip4.octets());
    if let Some(mac) = lladdr {
        // NDA_LLADDR (len = 4 + 6 = 10, padded to 12)
        body.extend_from_slice(&10u16.to_ne_bytes());
        body.extend_from_slice(&libc::NDA_LLADDR.to_ne_bytes());
        body.extend_from_slice(&mac);
        body.extend_from_slice(&[0, 0]);
    }
    body
}

#[test]
fn neighbor_record_size_is_pinned_to_32_bytes_18621() {
    assert_eq!(std::mem::size_of::<NeighborRecord>(), 32);
}

#[test]
fn standby_neighbors_refuse_standalone_active_rg_zero_and_broadcast_18621() {
    let (coord, _rx) = standby_test_coordinator();
    let host_rg1 = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let bcast_rg1 = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 255));
    let host_rg2 = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 10));
    let host_rg0 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

    // 1. Standalone (ha_state empty): must refuse everything.
    let applied = coord.apply_standby_neighbors_at(
        &[1],
        &[(IFINDEX_RG1, host_rg1, NeighborEntry { mac: PEER_MAC })],
        10_000_000_000,
    );
    assert_eq!(applied, 0, "standalone mode must refuse standby neighbors");
    assert!(coord.neighbors.dynamic.get(&(IFINDEX_RG1, host_rg1)).is_none());

    // Seed HA state: RG1 standby (active=false), RG2 active (active=true).
    coord
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: false,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                ..HAGroupStatus::default()
            },
        ])
        .expect("seed HA state");

    // 2. Active RG2, RG0, directed broadcast, and multicast MAC must all be refused;
    //    only valid unicast on standby RG1 is admitted.
    let now_ns = monotonic_nanos();
    let applied = coord.apply_standby_neighbors_at(
        &[0, 1, 2],
        &[
            (IFINDEX_RG1, host_rg1, NeighborEntry { mac: PEER_MAC }),
            (IFINDEX_RG1, bcast_rg1, NeighborEntry { mac: PEER_MAC }),
            (
                IFINDEX_RG1,
                IpAddr::V4(Ipv4Addr::new(10, 0, 61, 103)),
                NeighborEntry {
                    mac: [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
                },
            ),
            (IFINDEX_RG2, host_rg2, NeighborEntry { mac: PEER_MAC }),
            (IFINDEX_RG0, host_rg0, NeighborEntry { mac: PEER_MAC }),
        ],
        now_ns,
    );
    assert_eq!(applied, 1, "only valid unicast on standby RG1 admitted");
    assert!(coord.neighbors.dynamic.is_peer_synced(&(IFINDEX_RG1, host_rg1)));
    assert!(coord.neighbors.dynamic.get(&(IFINDEX_RG1, bcast_rg1)).is_none());
    assert!(coord.neighbors.dynamic.get(&(IFINDEX_RG2, host_rg2)).is_none());
    assert!(coord.neighbors.dynamic.get(&(IFINDEX_RG0, host_rg0)).is_none());
}

#[test]
fn standby_does_not_forward_and_takeover_hits_immediately_while_warm_pass_fires_18621() {
    let (coord, rx) = standby_test_coordinator();
    let gw_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let key = (IFINDEX_RG1, gw_ip);

    // RG1 standby.
    coord
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("seed RG1 standby");

    let t0 = monotonic_nanos();
    let applied = coord.apply_standby_neighbors_at(
        &[1],
        &[(IFINDEX_RG1, gw_ip, NeighborEntry { mac: PEER_MAC })],
        t0,
    );
    assert_eq!(applied, 1);
    assert!(coord.neighbors.dynamic.is_peer_synced(&key));
    assert!(!coord.neighbors.dynamic.contains_locally_confirmed(&key));

    // While standby, HA gate MUST still reject forwarding with HAInactive.
    let ha_snapshot = coord.ha.rg_runtime.load();
    let now_secs = t0 / 1_000_000_000;
    let standby_res = enforce_ha_resolution_snapshot(
        &coord.forwarding,
        ha_snapshot.as_ref(),
        now_secs,
        ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: IFINDEX_RG1,
            tx_ifindex: IFINDEX_RG1,
            tunnel_endpoint_id: 0,
            next_hop: Some(gw_ip),
            neighbor_mac: Some(PEER_MAC),
            src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
    );
    assert_eq!(
        standby_res.disposition,
        ForwardingDisposition::HAInactive,
        "peer-synced neighbor must never permit forwarding while RG is standby"
    );

    // Promote RG1 -> active.
    coord
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("promote RG1");

    // 1. 0-miss immediate takeover: lookup_neighbor_entry hits PEER_SYNCED immediately!
    let resolved = lookup_neighbor_entry(
        &coord.forwarding,
        Some(&coord.neighbors.dynamic),
        IFINDEX_RG1,
        gw_ip,
    );
    assert_eq!(
        resolved.map(|e| e.mac),
        Some(PEER_MAC),
        "takeover must immediately resolve peer-synced neighbor with 0 misses"
    );

    // 2. Warm pass MUST still have fired for the PEER_SYNCED next-hop to obtain
    //    local ARP/ND confirmation in the background.
    let warm_item = rx
        .try_recv()
        .expect("queue_warm_pass must still solicit local confirmation for PEER_SYNCED key");
    assert_eq!(warm_item.ifindex, IFINDEX_RG1);
    assert_eq!(warm_item.hop, gw_ip);
    assert_eq!(warm_item.rg_id, 1);

    // 3. TTL was clamped to 30 s post-promotion grace: after 31 s it expires.
    let after_promote = monotonic_nanos();
    assert_eq!(
        coord
            .neighbors
            .dynamic
            .age_expired_peer_synced_neighbors(after_promote + PEER_SYNCED_POST_PROMOTE_GRACE_NS - 5_000_000_000),
        0,
        "peer-synced entry must survive within 30 s post-promotion grace"
    );
    assert_eq!(
        coord
            .neighbors
            .dynamic
            .age_expired_peer_synced_neighbors(after_promote + PEER_SYNCED_POST_PROMOTE_GRACE_NS + 1_000_000_000),
        1,
        "unconfirmed peer-synced entry must expire after 30 s post-promotion grace"
    );
    assert!(coord.neighbors.dynamic.get(&key).is_none());
}

#[test]
fn local_writes_overwrite_peer_synced_without_19231_refusal_and_peer_never_overwrites_local_18621() {
    let map = Arc::new(ShardedNeighborMap::new());
    let key = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)));
    let target_ifindexes: FastSet<i32> = [IFINDEX_RG1].into_iter().collect();
    let t0 = 100_000_000_000u64;

    // Seed PEER_SYNCED entry.
    assert_eq!(
        map.bulk_sync_standby_neighbors(
            &target_ifindexes,
            &[(key.0, key.1, NeighborEntry { mac: PEER_MAC })],
            t0
        ),
        1
    );
    assert!(map.is_peer_synced(&key));

    // fenced_neighbor_mac treats PEER_SYNCED as unpinned -> local MAC wins immediately.
    assert_eq!(
        fenced_neighbor_mac(None, Some(&map), key, LOCAL_MAC, false),
        LOCAL_MAC,
        "local manager MAC must win over PEER_SYNCED without #13951/#19231 refusal"
    );

    // Unsolicited kernel RTM_NEWNEIGH with a DIFFERENT MAC overwrites PEER_SYNCED
    // immediately with zero #19231 refusal or divergence.
    let monitored: FastSet<i32> = [IFINDEX_RG1].into_iter().collect();
    let body = build_ndmsg_v4(
        IFINDEX_RG1,
        Ipv4Addr::new(10, 0, 61, 102),
        Some(LOCAL_MAC),
        libc::NUD_REACHABLE,
    );
    let no_verify = |_: &ShardedNeighborMap, _: (i32, IpAddr), _: [u8; 6], _: u64| {
        panic!("PEER_SYNCED must never trigger #19231/#19232 verification");
    };
    let effect = parse_neighbor_msg_with_verify_at(
        libc::RTM_NEWNEIGH,
        &body,
        &monitored,
        &map,
        &no_verify,
        t0 + 1_000_000_000,
    );
    assert_eq!(effect, NeighborMsgEffect::Upserted);
    assert_eq!(map.get(&key).map(|e| e.mac), Some(LOCAL_MAC));
    assert!(!map.is_peer_synced(&key));
    assert!(map.contains_locally_confirmed(&key));
    assert_eq!(map.arp_overwrite_refusals(), 0);
    assert!(!map.is_kernel_diverged_for_held(&key, PEER_MAC));

    // Subsequent peer standby sync MUST NOT overwrite the locally confirmed entry!
    map.bulk_sync_standby_neighbors(
        &target_ifindexes,
        &[(key.0, key.1, NeighborEntry { mac: PEER_MAC })],
        t0 + 2_000_000_000,
    );
    assert_eq!(
        map.get(&key).map(|e| e.mac),
        Some(LOCAL_MAC),
        "bulk_sync_standby_neighbors must NEVER overwrite locally confirmed entry"
    );
    assert!(!map.is_peer_synced(&key));

    // Also verify RTM_DELNEIGH on a PEER_SYNCED entry removes immediately without
    // #19232 GC eviction grace.
    let key2 = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 109)));
    map.bulk_sync_standby_neighbors(
        &target_ifindexes,
        &[(key2.0, key2.1, NeighborEntry { mac: PEER_MAC })],
        t0 + 3_000_000_000,
    );
    assert!(map.is_peer_synced(&key2));
    let del_body = build_ndmsg_v4(
        IFINDEX_RG1,
        Ipv4Addr::new(10, 0, 61, 109),
        Some(PEER_MAC),
        libc::NUD_STALE,
    );
    let del_effect = parse_neighbor_msg_with_verify_at(
        libc::RTM_DELNEIGH,
        &del_body,
        &monitored,
        &map,
        &no_verify,
        t0 + 4_000_000_000,
    );
    assert_eq!(del_effect, NeighborMsgEffect::Removed);
    assert!(map.get(&key2).is_none());
}

#[test]
fn peer_synced_90s_ttl_and_post_promote_30s_clamp_expire_cleanly_18621() {
    let map = ShardedNeighborMap::new();
    let k1 = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 50)));
    let k2 = (IFINDEX_RG2, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 50)));
    let ifaces: FastSet<i32> = [IFINDEX_RG1, IFINDEX_RG2].into_iter().collect();
    let t0 = 500_000_000_000u64;

    map.bulk_sync_standby_neighbors(
        &ifaces,
        &[
            (k1.0, k1.1, NeighborEntry { mac: PEER_MAC }),
            (k2.0, k2.1, NeighborEntry { mac: PEER_MAC }),
        ],
        t0,
    );

    // Clamp only IFINDEX_RG1 to 30 s grace at t0 + 10 s (deadline = t0 + 40 s).
    let rg1_only: FastSet<i32> = [IFINDEX_RG1].into_iter().collect();
    assert_eq!(
        map.clamp_peer_synced_ttl_for_ifindexes(
            &rg1_only,
            t0 + 10_000_000_000,
            PEER_SYNCED_POST_PROMOTE_GRACE_NS,
        ),
        1
    );

    // At t0 + 39 s: both still alive.
    assert_eq!(map.age_expired_peer_synced_neighbors(t0 + 39_000_000_000), 0);
    // At t0 + 40 s: k1 expires (clamped 30 s grace), k2 survives (90 s TTL).
    assert_eq!(map.age_expired_peer_synced_neighbors(t0 + 40_000_000_000), 1);
    assert!(map.get(&k1).is_none());
    assert!(map.is_peer_synced(&k2));

    // At t0 + 89 s: k2 still alive.
    assert_eq!(
        map.age_expired_peer_synced_neighbors(t0 + PEER_SYNCED_NEIGHBOR_MAX_AGE_NS - 1_000_000_000),
        0
    );
    // At t0 + 90 s: k2 expires.
    assert_eq!(
        map.age_expired_peer_synced_neighbors(t0 + PEER_SYNCED_NEIGHBOR_MAX_AGE_NS),
        1
    );
    assert!(map.get(&k2).is_none());
}

#[test]
fn peer_synced_cap_4096_and_epoch_bumps_on_update_and_delete_18621() {
    let map = ShardedNeighborMap::new();
    let ifaces: FastSet<i32> = [IFINDEX_RG1].into_iter().collect();
    let t0 = 1_000_000_000_000u64;

    // Exceed MAX_STANDBY_NEIGHBORS (4096): aggregate count must stop at 4096.
    let mut over_cap = Vec::with_capacity(MAX_STANDBY_NEIGHBORS + 128);
    for i in 0..(MAX_STANDBY_NEIGHBORS + 128) {
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            ((i >> 16) & 0xff) as u8,
            ((i >> 8) & 0xff) as u8,
            ((i & 0xff) as u8).max(1),
        ));
        // Guarantee distinct IPs across all 4224 iterations.
        let ip = if matches!(ip, IpAddr::V4(v4) if v4.octets()[3] == 1 && (i & 0xff) == 0) {
            IpAddr::V4(Ipv4Addr::new(
                10,
                128 + ((i >> 16) & 0x7f) as u8,
                ((i >> 8) & 0xff) as u8,
                1,
            ))
        } else {
            ip
        };
        over_cap.push((IFINDEX_RG1, ip, NeighborEntry { mac: PEER_MAC }));
    }
    let applied = map.bulk_sync_standby_neighbors(&ifaces, &over_cap, t0);
    assert!(
        applied <= MAX_STANDBY_NEIGHBORS,
        "applied {applied} exceeded MAX_STANDBY_NEIGHBORS ({MAX_STANDBY_NEIGHBORS})"
    );
    assert!(
        map.len() <= MAX_STANDBY_NEIGHBORS,
        "map len {} exceeded MAX_STANDBY_NEIGHBORS ({MAX_STANDBY_NEIGHBORS})",
        map.len()
    );
    assert_eq!(applied, map.len());

    // Now test M1 -> M2 update and stale deletion bumping shard_mac_epoch & epoch_version.
    let map2 = ShardedNeighborMap::new();
    let k = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 42)));
    assert_eq!(
        map2.bulk_sync_standby_neighbors(&ifaces, &[(k.0, k.1, NeighborEntry { mac: PEER_MAC })], t0),
        1
    );
    let shard_ep0 = map2.mac_change_epoch_for(&k);
    let global_ver0 = map2.epoch_version();

    // MAC update M1 -> M2 must bump BOTH shard_mac_epoch and epoch_version.
    assert_eq!(
        map2.bulk_sync_standby_neighbors(
            &ifaces,
            &[(k.0, k.1, NeighborEntry { mac: LOCAL_MAC })],
            t0 + 1_000_000_000,
        ),
        1
    );
    let shard_ep1 = map2.mac_change_epoch_for(&k);
    let global_ver1 = map2.epoch_version();
    assert!(shard_ep1 > shard_ep0, "PEER_SYNCED M1->M2 must bump shard_mac_epoch");
    assert!(global_ver1 > global_ver0, "PEER_SYNCED M1->M2 must bump epoch_version");

    // Stale deletion (empty incoming set for target_ifindexes) must also bump both.
    assert_eq!(
        map2.bulk_sync_standby_neighbors(&ifaces, &[], t0 + 2_000_000_000),
        0
    );
    assert!(map2.get(&k).is_none());
    assert!(
        map2.mac_change_epoch_for(&k) > shard_ep1,
        "stale PEER_SYNCED deletion must bump shard_mac_epoch"
    );
    assert!(
        map2.epoch_version() > global_ver1,
        "stale PEER_SYNCED deletion must bump epoch_version"
    );
}

#[test]
fn active_rx_traffic_promotes_peer_synced_past_30s_post_promote_clamp_18621() {
    let map = ShardedNeighborMap::new();
    let k_single = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 61)));
    let k_pair_phys = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 62)));
    let k_pair_vlan = (IFINDEX_RG2, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 62)));
    let ifaces: FastSet<i32> = [IFINDEX_RG1, IFINDEX_RG2].into_iter().collect();
    let t0 = 2_000_000_000_000u64;

    assert_eq!(
        map.bulk_sync_standby_neighbors(
            &ifaces,
            &[
                (k_single.0, k_single.1, NeighborEntry { mac: PEER_MAC }),
                (k_pair_phys.0, k_pair_phys.1, NeighborEntry { mac: PEER_MAC }),
                (k_pair_vlan.0, k_pair_vlan.1, NeighborEntry { mac: PEER_MAC }),
            ],
            t0,
        ),
        3
    );

    // Simulate RG promotion clamping PEER_SYNCED TTLs to 30 s at t0 + 5 s (deadline = t0 + 35 s).
    assert_eq!(
        map.clamp_peer_synced_ttl_for_ifindexes(
            &ifaces,
            t0 + 5_000_000_000,
            PEER_SYNCED_POST_PROMOTE_GRACE_NS,
        ),
        3
    );

    // Active same-MAC RX traffic at t0 + 10 s must promote PEER_SYNCED via BOTH
    // get_with_capacity_for_rx_learn and refresh_rx_learned_pair.
    let rx_now = t0 + 10_000_000_000;
    let (entry, _at_cap) = map.get_with_capacity_for_rx_learn(&k_single, PEER_MAC, rx_now);
    assert_eq!(entry.map(|e| e.mac), Some(PEER_MAC));
    assert!(!map.is_peer_synced(&k_single), "single RX hit must clear PEER_SYNCED");
    assert!(map.contains_locally_confirmed(&k_single));
    assert_eq!(
        map.get_with_last_seen(&k_single).map(|(_, ts)| ts),
        Some(rx_now),
        "promoted RX entry must carry current now_ns, not future expiry deadline"
    );

    assert!(map.refresh_rx_learned_pair(&[k_pair_phys, k_pair_vlan], PEER_MAC, rx_now));
    for k in [k_pair_phys, k_pair_vlan] {
        assert!(!map.is_peer_synced(&k), "VLAN pair RX hit must clear PEER_SYNCED");
        assert!(map.contains_locally_confirmed(&k));
        assert_eq!(map.get_with_last_seen(&k).map(|(_, ts)| ts), Some(rx_now));
    }

    // Past the 30 s post-promotion clamp (t0 + 60 s), all 3 promoted hosts survive!
    assert_eq!(
        map.age_expired_peer_synced_neighbors(t0 + 60_000_000_000),
        0,
        "RX-promoted hosts must NOT expire at t_promote + 30 s"
    );
    assert!(map.get(&k_single).is_some());
    assert!(map.get(&k_pair_phys).is_some());
    assert!(map.get(&k_pair_vlan).is_some());
}

#[test]
fn xsk_ndp_na_and_arp_promote_or_overwrite_peer_synced_and_consume_probe_18621() {
    let map = ShardedNeighborMap::new();
    let ifaces: FastSet<i32> = [IFINDEX_RG1].into_iter().collect();
    let t0 = 3_000_000_000_000u64;

    // 1. IPv6 XSK NA differing MAC overwrites PEER_SYNCED without O=1/S=1,
    //    consumes matching probe token, and bumps shard_mac_epoch & epoch_version.
    let v6_diff = (IFINDEX_RG1, IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)));
    assert_eq!(
        map.bulk_sync_standby_neighbors(
            &ifaces,
            &[(v6_diff.0, v6_diff.1, NeighborEntry { mac: PEER_MAC })],
            t0,
        ),
        1
    );
    map.record_neighbor_probe(v6_diff, t0 + 1_000_000_000);
    assert_eq!(map.shard_probe_count(&v6_diff), 1);

    // If a conflicting static_prior_mac is present, unsolicited NA is still refused.
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(
            v6_diff,
            NeighborEntry { mac: LOCAL_MAC },
            false,
            false,
            Some(PEER_MAC),
            t0 + 2_000_000_000,
        ),
        None,
        "conflicting static_prior_mac must still block unsolicited NA"
    );

    let ep_before = map.mac_change_epoch_for(&v6_diff);
    let ver_before = map.epoch_version();
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(
            v6_diff,
            NeighborEntry { mac: LOCAL_MAC },
            false,
            false,
            None,
            t0 + 2_000_000_000,
        ),
        Some(true),
        "IPv6 XSK NA must overwrite stale differing-MAC PEER_SYNCED"
    );
    assert_eq!(map.get(&v6_diff).map(|e| e.mac), Some(LOCAL_MAC));
    assert!(!map.is_peer_synced(&v6_diff));
    assert_eq!(map.shard_probe_count(&v6_diff), 0, "probe token must be consumed");
    assert!(map.mac_change_epoch_for(&v6_diff) > ep_before);
    assert!(map.epoch_version() > ver_before);

    // 2. IPv6 XSK NA same-MAC promotes PEER_SYNCED, consumes probe token,
    //    returns Some(true) (for add_kernel_neighbor), without bumping shard epoch.
    let v6_same = (IFINDEX_RG1, IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x11)));
    assert_eq!(
        map.bulk_sync_standby_neighbors(
            &ifaces,
            &[(v6_same.0, v6_same.1, NeighborEntry { mac: PEER_MAC })],
            t0,
        ),
        1
    );
    map.record_neighbor_probe(v6_same, t0 + 1_000_000_000);
    let ep_same = map.mac_change_epoch_for(&v6_same);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(
            v6_same,
            NeighborEntry { mac: PEER_MAC },
            false,
            false,
            None,
            t0 + 2_000_000_000,
        ),
        Some(true),
        "same-MAC XSK NA promotion of PEER_SYNCED must return Some(true) so kernel is programmed once"
    );
    assert!(!map.is_peer_synced(&v6_same));
    assert_eq!(map.shard_probe_count(&v6_same), 0);
    assert_eq!(
        map.mac_change_epoch_for(&v6_same),
        ep_same,
        "same-MAC promotion must not bump shard_mac_epoch"
    );

    // 3. IPv4 XSK ARP same-MAC promotion returns Some(true) and consumes probe token,
    //    whereas kernel-monitor same-MAC insert_if_changed returns false.
    let v4_xsk = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 71)));
    let v4_kern = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 72)));
    assert_eq!(
        map.bulk_sync_standby_neighbors(
            &ifaces,
            &[
                (v4_xsk.0, v4_xsk.1, NeighborEntry { mac: PEER_MAC }),
                (v4_kern.0, v4_kern.1, NeighborEntry { mac: PEER_MAC }),
            ],
            t0,
        ),
        2
    );
    map.record_neighbor_probe(v4_xsk, t0 + 1_000_000_000);
    let ep_arp = map.mac_change_epoch_for(&v4_xsk);
    assert_eq!(
        map.insert_arp_reply_if_solicited_allows_at(
            v4_xsk,
            NeighborEntry { mac: PEER_MAC },
            false,
            t0 + 2_000_000_000,
        ),
        Some(true),
        "same-MAC XSK ARP promotion of PEER_SYNCED must return Some(true)"
    );
    assert!(!map.is_peer_synced(&v4_xsk));
    assert_eq!(map.shard_probe_count(&v4_xsk), 0);
    assert_eq!(map.mac_change_epoch_for(&v4_xsk), ep_arp);

    // Kernel-monitor same-MAC promotion keeps Some(false) / false.
    assert!(
        !map.insert_if_changed(v4_kern, NeighborEntry { mac: PEER_MAC }),
        "kernel-monitor same-MAC promotion must keep false"
    );
    assert!(!map.is_peer_synced(&v4_kern));
    assert!(map.contains_locally_confirmed(&v4_kern));
}

#[test]
fn apply_manager_neighbors_replace_preserves_unrelated_peer_synced_and_clears_deadline_18621() {
    let (mut coord, _rx) = standby_test_coordinator();
    coord
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("seed RG1 standby");

    let k_promote = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 80)));
    let k_unrelated = (IFINDEX_RG1, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 81)));
    let t0 = 4_000_000_000_000u64;
    let future_deadline = t0 + PEER_SYNCED_NEIGHBOR_MAX_AGE_NS;

    assert_eq!(
        coord.apply_standby_neighbors_at(
            &[1],
            &[
                (k_promote.0, k_promote.1, NeighborEntry { mac: PEER_MAC }),
                (k_unrelated.0, k_unrelated.1, NeighborEntry { mac: PEER_MAC }),
            ],
            t0,
        ),
        2
    );
    assert_eq!(
        coord.neighbors.dynamic.get_with_last_seen(&k_promote).map(|(_, ts)| ts),
        Some(future_deadline)
    );

    // apply_manager_neighbors(replace = true) for k_promote must preserve unrelated
    // PEER_SYNCED k_unrelated AND promote k_promote without carrying future_deadline.
    assert!(coord.apply_manager_neighbors(
        true,
        1,
        &[(k_promote.0, k_promote.1, NeighborEntry { mac: PEER_MAC })],
    ));
    assert!(
        coord.neighbors.dynamic.is_peer_synced(&k_unrelated),
        "unrelated PEER_SYNCED entry must survive apply_manager_neighbors(replace=true)"
    );
    assert!(
        !coord.neighbors.dynamic.is_peer_synced(&k_promote),
        "matching manager key must be promoted out of PEER_SYNCED"
    );
    assert!(coord.neighbors.dynamic.contains_locally_confirmed(&k_promote));
    let promoted_ts = coord
        .neighbors
        .dynamic
        .get_with_last_seen(&k_promote)
        .map(|(_, ts)| ts)
        .expect("promoted key present");
    assert_ne!(
        promoted_ts, future_deadline,
        "promoted manager entry must never inherit PEER_SYNCED's future expiry deadline"
    );
    assert_eq!(promoted_ts, 0);
}

#[test]
fn standby_neighbors_reject_owned_ip_skip_static_and_purge_on_standalone_18621() {
    let (mut coord, _rx) = standby_test_coordinator();
    let owned_vip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1));
    let static_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 90));
    let standby_host = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 91));

    // Pre-populate a static neighbor on IFINDEX_RG1.
    coord
        .forwarding
        .neighbors
        .insert((IFINDEX_RG1, static_ip), NeighborEntry { mac: LOCAL_MAC });

    coord
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("seed RG1 standby");

    let t0 = 5_000_000_000_000u64;
    let applied = coord.apply_standby_neighbors_at(
        &[1],
        &[
            (IFINDEX_RG1, owned_vip, NeighborEntry { mac: PEER_MAC }),
            (IFINDEX_RG1, static_ip, NeighborEntry { mac: PEER_MAC }),
            (IFINDEX_RG1, standby_host, NeighborEntry { mac: PEER_MAC }),
        ],
        t0,
    );
    assert_eq!(applied, 1, "owned IP and static-table key must be rejected/skipped");
    assert!(coord.neighbors.dynamic.get(&(IFINDEX_RG1, owned_vip)).is_none());
    assert!(coord.neighbors.dynamic.get(&(IFINDEX_RG1, static_ip)).is_none());
    assert!(coord.neighbors.dynamic.is_peer_synced(&(IFINDEX_RG1, standby_host)));

    // HA -> standalone transition (update_ha_state(&[])) must purge all PEER_SYNCED
    // entries and bump shard_mac_epoch & epoch_version.
    let key = (IFINDEX_RG1, standby_host);
    let ep_before = coord.neighbors.dynamic.mac_change_epoch_for(&key);
    let ver_before = coord.neighbors.dynamic.epoch_version();
    coord.update_ha_state(&[]).expect("transition to standalone");
    assert!(
        coord.neighbors.dynamic.get(&key).is_none(),
        "HA -> standalone transition must purge all PEER_SYNCED entries"
    );
    assert!(coord.neighbors.dynamic.mac_change_epoch_for(&key) > ep_before);
    assert!(coord.neighbors.dynamic.epoch_version() > ver_before);
}

#[test]
fn nud_incomplete_preserves_peer_synced_while_failed_and_noarp_remove_18621() {
    let (coord, _rx) = standby_test_coordinator();
    coord
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("seed RG1 standby");

    let ip_inc = Ipv4Addr::new(10, 0, 61, 120);
    let ip_fail = Ipv4Addr::new(10, 0, 61, 121);
    let ip_noarp = Ipv4Addr::new(10, 0, 61, 122);
    let ip_local = Ipv4Addr::new(10, 0, 61, 123);
    let k_inc = (IFINDEX_RG1, IpAddr::V4(ip_inc));
    let k_fail = (IFINDEX_RG1, IpAddr::V4(ip_fail));
    let k_noarp = (IFINDEX_RG1, IpAddr::V4(ip_noarp));
    let k_local = (IFINDEX_RG1, IpAddr::V4(ip_local));
    let t0 = 6_000_000_000_000u64;

    assert_eq!(
        coord.apply_standby_neighbors_at(
            &[1],
            &[
                (IFINDEX_RG1, IpAddr::V4(ip_inc), NeighborEntry { mac: PEER_MAC }),
                (IFINDEX_RG1, IpAddr::V4(ip_fail), NeighborEntry { mac: PEER_MAC }),
                (IFINDEX_RG1, IpAddr::V4(ip_noarp), NeighborEntry { mac: PEER_MAC }),
            ],
            t0,
        ),
        3
    );
    coord
        .neighbors
        .dynamic
        .insert_if_changed(k_local, NeighborEntry { mac: LOCAL_MAC });

    let monitored: FastSet<i32> = [IFINDEX_RG1].into_iter().collect();
    let no_verify = |_: &ShardedNeighborMap, _: (i32, IpAddr), _: [u8; 6], _: u64| {
        panic!("PEER_SYNCED must never trigger #19231/#19232 verification");
    };

    // 1. Pure RTM_NEWNEIGH(NUD_INCOMPLETE) during warm-pass solicitation MUST
    //    preserve PEER_SYNCED with zero epoch bump so lookup still succeeds.
    let ep_inc = coord.neighbors.dynamic.mac_change_epoch_for(&k_inc);
    let ver_inc = coord.neighbors.dynamic.epoch_version();
    let body_inc = build_ndmsg_v4(IFINDEX_RG1, ip_inc, None, libc::NUD_INCOMPLETE);
    let eff_inc = parse_neighbor_msg_with_verify_at(
        libc::RTM_NEWNEIGH,
        &body_inc,
        &monitored,
        &coord.neighbors.dynamic,
        &no_verify,
        t0 + 1_000_000_000,
    );
    assert_eq!(eff_inc, NeighborMsgEffect::None);
    assert!(coord.neighbors.dynamic.is_peer_synced(&k_inc));
    assert_eq!(
        lookup_neighbor_entry(
            &coord.forwarding,
            Some(&coord.neighbors.dynamic),
            IFINDEX_RG1,
            IpAddr::V4(ip_inc),
        )
        .map(|e| e.mac),
        Some(PEER_MAC),
        "PEER_SYNCED must remain resolvable while kernel warm-pass probe is NUD_INCOMPLETE"
    );
    assert_eq!(
        coord.neighbors.dynamic.mac_change_epoch_for(&k_inc),
        ep_inc,
        "preserving PEER_SYNCED on NUD_INCOMPLETE must not bump shard_mac_epoch"
    );
    assert_eq!(
        coord.neighbors.dynamic.epoch_version(),
        ver_inc,
        "preserving PEER_SYNCED on NUD_INCOMPLETE must not bump epoch_version"
    );

    // Locally confirmed non-diverged entry still removes on NUD_INCOMPLETE.
    let body_local = build_ndmsg_v4(IFINDEX_RG1, ip_local, None, libc::NUD_INCOMPLETE);
    let eff_local = parse_neighbor_msg_with_verify_at(
        libc::RTM_NEWNEIGH,
        &body_local,
        &monitored,
        &coord.neighbors.dynamic,
        &no_verify,
        t0 + 1_500_000_000,
    );
    assert_eq!(eff_local, NeighborMsgEffect::Removed);
    assert!(coord.neighbors.dynamic.get(&k_local).is_none());

    // 2. RTM_NEWNEIGH(NUD_FAILED) removes PEER_SYNCED immediately and bumps epochs.
    let ep_fail = coord.neighbors.dynamic.mac_change_epoch_for(&k_fail);
    let ver_fail = coord.neighbors.dynamic.epoch_version();
    let body_fail = build_ndmsg_v4(IFINDEX_RG1, ip_fail, None, libc::NUD_FAILED);
    let eff_fail = parse_neighbor_msg_with_verify_at(
        libc::RTM_NEWNEIGH,
        &body_fail,
        &monitored,
        &coord.neighbors.dynamic,
        &no_verify,
        t0 + 2_000_000_000,
    );
    assert_eq!(eff_fail, NeighborMsgEffect::Removed);
    assert!(coord.neighbors.dynamic.get(&k_fail).is_none());
    assert!(coord.neighbors.dynamic.mac_change_epoch_for(&k_fail) > ep_fail);
    assert!(coord.neighbors.dynamic.epoch_version() > ver_fail);

    // 3. RTM_NEWNEIGH(NUD_NOARP) removes PEER_SYNCED immediately and bumps epochs.
    let ep_noarp = coord.neighbors.dynamic.mac_change_epoch_for(&k_noarp);
    let ver_noarp = coord.neighbors.dynamic.epoch_version();
    let body_noarp = build_ndmsg_v4(IFINDEX_RG1, ip_noarp, None, libc::NUD_NOARP);
    let eff_noarp = parse_neighbor_msg_with_verify_at(
        libc::RTM_NEWNEIGH,
        &body_noarp,
        &monitored,
        &coord.neighbors.dynamic,
        &no_verify,
        t0 + 3_000_000_000,
    );
    assert_eq!(eff_noarp, NeighborMsgEffect::Removed);
    assert!(coord.neighbors.dynamic.get(&k_noarp).is_none());
    assert!(coord.neighbors.dynamic.mac_change_epoch_for(&k_noarp) > ep_noarp);
    assert!(coord.neighbors.dynamic.epoch_version() > ver_noarp);
}

/// #20857: Replaying a cached standby neighbor at age 89 s (1 s remaining) must
/// preserve the original 90 s expiry deadline on BOTH the same helper and a
/// freshly restarted helper on an independent monotonic clock, while a
/// genuinely new identical peer observation restores the full 90 s window.
#[test]
fn standby_neighbor_replay_preserves_remaining_ttl_and_fresh_snapshot_extends_20857() {
    let (coord_same, _rx1) = standby_test_coordinator();
    coord_same
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: false,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: false,
                ..HAGroupStatus::default()
            },
        ])
        .expect("seed RG1+RG2 standby");

    let ip_rg1 = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 150));
    let ip_rg2 = IpAddr::V4(Ipv4Addr::new(10, 0, 62, 150));
    let k1 = (IFINDEX_RG1, ip_rg1);
    let k2 = (IFINDEX_RG2, ip_rg2);
    let t0 = 10_000_000_000_000u64;
    let sec = 1_000_000_000u64;

    // 1. Fresh peer observation at t0 installs both entries with 90 s deadline (t0 + 90 s).
    assert_eq!(
        coord_same.apply_standby_neighbors_with_ttls_at(
            &[1, 2],
            &[],
            &[
                (IFINDEX_RG1, ip_rg1, NeighborEntry { mac: PEER_MAC }),
                (IFINDEX_RG2, ip_rg2, NeighborEntry { mac: PEER_MAC }),
            ],
            t0,
        ),
        2
    );

    // 2. At t0 + 89 s, cache replay carries RG1=1000 ms remaining and RG2=60000 ms remaining.
    //    On the SAME helper, existing deadlines must NOT be extended (RG1 stays at t0 + 90 s).
    assert_eq!(
        coord_same.apply_standby_neighbors_with_ttls_at(
            &[1, 2],
            &[1_000, 60_000],
            &[
                (IFINDEX_RG1, ip_rg1, NeighborEntry { mac: PEER_MAC }),
                (IFINDEX_RG2, ip_rg2, NeighborEntry { mac: PEER_MAC }),
            ],
            t0 + 89 * sec,
        ),
        2
    );
    // Still live at t0 + 89.5 s.
    assert_eq!(
        coord_same
            .neighbors
            .dynamic
            .age_expired_peer_synced_neighbors(t0 + 89 * sec + 500_000_000),
        0
    );
    assert!(coord_same.neighbors.dynamic.get(&k1).is_some());
    // Expires at original t0 + 90 s deadline (does NOT get a second 90 s period).
    assert_eq!(
        coord_same
            .neighbors
            .dynamic
            .age_expired_peer_synced_neighbors(t0 + 90 * sec),
        2,
        "#20857: same-helper replay must not extend original 90 s deadline"
    );
    assert!(coord_same.neighbors.dynamic.get(&k1).is_none());

    // 3. Freshly restarted helper on an INDEPENDENT monotonic clock r1 receives
    //    replay at RG1 age 89 s (1000 ms remaining) and RG2 age 30 s (60000 ms remaining).
    let (coord_restarted, _rx2) = standby_test_coordinator();
    coord_restarted
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: false,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: false,
                ..HAGroupStatus::default()
            },
        ])
        .expect("seed RG1+RG2 on restarted helper");
    let r1 = 500_000_000_000u64;
    assert_eq!(
        coord_restarted.apply_standby_neighbors_with_ttls_at(
            &[1, 2],
            &[1_000, 60_000],
            &[
                (IFINDEX_RG1, ip_rg1, NeighborEntry { mac: PEER_MAC }),
                (IFINDEX_RG2, ip_rg2, NeighborEntry { mac: PEER_MAC }),
            ],
            r1,
        ),
        2
    );
    // At r1 + 1 s, RG1 expires cleanly while RG2 (60 s remaining) survives.
    assert_eq!(
        coord_restarted
            .neighbors
            .dynamic
            .age_expired_peer_synced_neighbors(r1 + sec),
        1
    );
    assert!(
        coord_restarted.neighbors.dynamic.get(&k1).is_none(),
        "#20857: RG1 replayed with 1000 ms remaining must expire at r1 + 1 s"
    );
    assert!(
        coord_restarted.neighbors.dynamic.get(&k2).is_some(),
        "#20857: RG2 replayed with 60000 ms remaining must stay live at r1 + 1 s"
    );

    // 4. Genuinely new identical peer observation (empty rg_ttl_ms) for RG2 at
    //    r1 + 59 s restores a full 90 s freshness window (r1 + 149 s).
    assert_eq!(
        coord_restarted.apply_standby_neighbors_with_ttls_at(
            &[2],
            &[],
            &[(IFINDEX_RG2, ip_rg2, NeighborEntry { mac: PEER_MAC })],
            r1 + 59 * sec,
        ),
        1
    );
    assert_eq!(
        coord_restarted
            .neighbors
            .dynamic
            .age_expired_peer_synced_neighbors(r1 + 148 * sec),
        0,
        "#20857: fresh peer snapshot must restore full 90 s window"
    );
    assert!(coord_restarted.neighbors.dynamic.get(&k2).is_some());
    assert_eq!(
        coord_restarted
            .neighbors
            .dynamic
            .age_expired_peer_synced_neighbors(r1 + 149 * sec),
        1
    );
    assert!(coord_restarted.neighbors.dynamic.get(&k2).is_none());

    // 5. Replay with 0 ms remaining validity must not install expired entry.
    assert_eq!(
        coord_restarted.apply_standby_neighbors_with_ttls_at(
            &[1],
            &[0],
            &[(IFINDEX_RG1, ip_rg1, NeighborEntry { mac: PEER_MAC })],
            r1 + 150 * sec,
        ),
        0
    );
    assert!(coord_restarted.neighbors.dynamic.get(&k1).is_none());
}
