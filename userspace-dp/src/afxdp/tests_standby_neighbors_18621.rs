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
    NeighborRecord, PEER_SYNCED_NEIGHBOR_MAX_AGE_NS, PEER_SYNCED_POST_PROMOTE_GRACE_NS,
    ShardedNeighborMap,
};
use super::*;
use std::net::{IpAddr, Ipv4Addr};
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
