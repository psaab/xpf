//! #20079: refused usable-state IPv6 RTM_NEWNEIGH updates (REACHABLE/STALE/DELAY,
//! not only NUD_PROBE) must start bounded held-MAC verification so a genuine IPv6
//! MAC move converges even when daemon NS takes the kernel straight to REACHABLE,
//! while a live held peer answering solicitation stays defended.

use super::*;
use crate::afxdp::neighbor::{
    handle_refused_probe_with_solicit, parse_neighbor_msg_with_verify_at,
    sweep_refused_probe_verifications, NeighborMsgEffect, REFUSED_PROBE_VERIFY_WINDOW_NS,
};
use std::sync::atomic::AtomicU64;

const IFIDX: i32 = 19;
const PEER_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x200, 0x79, 0, 0, 0, 1);
const HELD_MAC: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
const MOVED_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

fn newneigh_v6_body(ifindex: i32, ip: Ipv6Addr, mac: [u8; 6], state: u16) -> Vec<u8> {
    let mut body = vec![0u8; 12];
    body[0] = libc::AF_INET6 as u8;
    body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    body[8..10].copy_from_slice(&state.to_ne_bytes());
    // NDA_DST (type 1), 16 bytes -> rta_len = 20 (already 4-byte aligned)
    body.extend_from_slice(&20u16.to_ne_bytes());
    body.extend_from_slice(&1u16.to_ne_bytes());
    body.extend_from_slice(&ip.octets());
    // NDA_LLADDR (type 2), 6 bytes -> rta_len = 10, padded to 12
    body.extend_from_slice(&10u16.to_ne_bytes());
    body.extend_from_slice(&2u16.to_ne_bytes());
    body.extend_from_slice(&mac);
    body.extend_from_slice(&[0u8; 2]);
    body
}

#[test]
fn refused_ipv6_reachable_and_stale_start_held_mac_verification_20079() {
    let key = (IFIDX, IpAddr::V6(PEER_V6));
    let mut monitored = FastSet::default();
    monitored.insert(IFIDX);

    for state in [libc::NUD_REACHABLE, libc::NUD_STALE] {
        let dynamic = Arc::new(ShardedNeighborMap::new());
        dynamic.insert(key, NeighborEntry { mac: HELD_MAC });

        let verify_calls: std::sync::Mutex<Vec<((i32, IpAddr), [u8; 6])>> =
            std::sync::Mutex::new(Vec::new());
        let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
            verify_calls.lock().unwrap().push((k, m));
            handle_refused_probe_with_solicit(map, k, m, now, false, &|_, _, _| true);
        };

        let t0 = 5_000_000_000u64;
        let effect = parse_neighbor_msg_with_verify_at(
            libc::RTM_NEWNEIGH,
            &newneigh_v6_body(IFIDX, PEER_V6, MOVED_MAC, state),
            &monitored,
            &dynamic,
            &verify,
            t0,
        );
        assert_eq!(effect, NeighborMsgEffect::None);
        assert_eq!(
            dynamic.get(&key).map(|e| e.mac),
            Some(HELD_MAC),
            "unsolicited differing IPv6 update must not immediately replace held MAC"
        );
        assert_eq!(
            *verify_calls.lock().unwrap(),
            vec![(key, HELD_MAC)],
            "refused IPv6 usable-state (0x{state:x}) update must initiate held-MAC verification"
        );

        // Silent old MAC expires after 5 s window and converges via on_drop.
        let neigh_gen = AtomicU64::new(1);
        let on_drop = |k: (i32, IpAddr), _now: u64| {
            dynamic.insert(k, NeighborEntry { mac: MOVED_MAC });
        };
        sweep_refused_probe_verifications(
            &dynamic,
            &neigh_gen,
            t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000,
            false,
            &|_, _, _| true,
            &on_drop,
        );
        assert_eq!(
            dynamic.get(&key).map(|e| e.mac),
            Some(MOVED_MAC),
            "silent held IPv6 MAC must converge to moved MAC after verification window"
        );
    }
}

#[test]
fn refused_ipv6_reachable_keeps_live_held_peer_defended_20079() {
    let key = (IFIDX, IpAddr::V6(PEER_V6));
    let mut monitored = FastSet::default();
    monitored.insert(IFIDX);
    let dynamic = Arc::new(ShardedNeighborMap::new());
    dynamic.insert(key, NeighborEntry { mac: HELD_MAC });

    let t0 = 5_000_000_000u64;
    let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
        handle_refused_probe_with_solicit(map, k, m, now, false, &|_, _, _| true);
    };
    let _ = parse_neighbor_msg_with_verify_at(
        libc::RTM_NEWNEIGH,
        &newneigh_v6_body(IFIDX, PEER_V6, MOVED_MAC, libc::NUD_REACHABLE),
        &monitored,
        &dynamic,
        &verify,
        t0,
    );
    // Live peer answers our unicast NS at t0 + 100ms, advancing last_seen_ns.
    assert!(dynamic.refresh_rx_learned_pair(&[key], HELD_MAC, t0 + 100_000_000));

    let neigh_gen = AtomicU64::new(1);
    let dropped = std::sync::atomic::AtomicBool::new(false);
    let on_drop = |_: (i32, IpAddr), _: u64| {
        dropped.store(true, std::sync::atomic::Ordering::Relaxed);
    };
    sweep_refused_probe_verifications(
        &dynamic,
        &neigh_gen,
        t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000,
        false,
        &|_, _, _| true,
        &on_drop,
    );
    assert!(
        !dropped.load(std::sync::atomic::Ordering::Relaxed),
        "live held IPv6 peer must NOT be evicted"
    );
    assert_eq!(dynamic.get(&key).map(|e| e.mac), Some(HELD_MAC));
}
