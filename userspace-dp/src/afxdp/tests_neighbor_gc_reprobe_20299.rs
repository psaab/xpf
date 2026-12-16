//! #20299: steady-state and periodic-sweep held-MAC verification closures must
//! share the #19232 GC-eviction kernel re-probe logic with the startup-dump
//! handler so live GC-evicted neighbors recreate kernel NUD state instead of
//! expiring at the 30 s grace boundary, while diverged/spoofed rows never
//! re-probe the kernel.

use super::*;
use crate::afxdp::neighbor::{
    handle_refused_probe_with_solicit, parse_neighbor_msg_with_verify_at,
    solicit_with_gc_reprobe_hooks, NeighborMsgEffect,
};
use std::sync::atomic::{AtomicUsize, Ordering};

const IFIDX: i32 = 22;
const PEER_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 42);
const HELD_MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x42];
const ATTACK_MAC: [u8; 6] = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x42];

fn delneigh_v4_body(ifindex: i32, ip: Ipv4Addr, mac: [u8; 6], state: u16) -> Vec<u8> {
    let mut body = vec![0u8; 12];
    body[0] = libc::AF_INET as u8;
    body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    body[8..10].copy_from_slice(&state.to_ne_bytes());
    body.extend_from_slice(&8u16.to_ne_bytes());
    body.extend_from_slice(&1u16.to_ne_bytes());
    body.extend_from_slice(&ip.octets());
    body.extend_from_slice(&10u16.to_ne_bytes());
    body.extend_from_slice(&2u16.to_ne_bytes());
    body.extend_from_slice(&mac);
    body.extend_from_slice(&[0u8; 2]);
    body
}

#[test]
fn steady_state_gc_eviction_delneigh_triggers_kernel_reprobe_20299() {
    let key = (IFIDX, IpAddr::V4(PEER_V4));
    let mut monitored = FastSet::default();
    monitored.insert(IFIDX);
    let dynamic = Arc::new(ShardedNeighborMap::new());
    dynamic.insert(key, NeighborEntry { mac: HELD_MAC });

    let af_solicits = AtomicUsize::new(0);
    let kernel_reprobes = AtomicUsize::new(0);

    // Mirrors the steady-state monitor `verify` closure in neighbor.rs.
    let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), held: [u8; 6], now_ns: u64| {
        let solicit = |ifindex: i32, target: IpAddr, mac: [u8; 6]| {
            solicit_with_gc_reprobe_hooks(
                map,
                (ifindex, target),
                mac,
                |_, _, _| {
                    af_solicits.fetch_add(1, Ordering::Relaxed);
                    true
                },
                |_, _| {
                    kernel_reprobes.fetch_add(1, Ordering::Relaxed);
                },
            )
        };
        let _ = handle_refused_probe_with_solicit(map, k, held, now_ns, false, &solicit);
    };

    let t0 = 5_000_000_000u64;
    let effect = parse_neighbor_msg_with_verify_at(
        libc::RTM_DELNEIGH,
        &delneigh_v4_body(IFIDX, PEER_V4, HELD_MAC, libc::NUD_STALE),
        &monitored,
        &dynamic,
        &verify,
        t0,
    );
    assert_eq!(effect, NeighborMsgEffect::None);
    assert_eq!(
        af_solicits.load(Ordering::Relaxed),
        1,
        "GC-evicted usable DELNEIGH must fire unicast AF_PACKET solicitation"
    );
    assert_eq!(
        kernel_reprobes.load(Ordering::Relaxed),
        1,
        "steady-state GC-evicted usable DELNEIGH must fire kernel re-probe (#20299)"
    );
    // Probe token remains strictly MAC-bound to HELD_MAC (never wildcard).
    assert!(dynamic.peek_arp_reply_solicited_for_mac(&key, Some(HELD_MAC), t0 + 1_000));
    assert!(!dynamic.peek_arp_reply_solicited_for_mac(&key, Some(ATTACK_MAC), t0 + 1_000));
}

#[test]
fn diverged_delneigh_never_triggers_kernel_reprobe_20299() {
    let key = (IFIDX, IpAddr::V4(PEER_V4));
    let mut monitored = FastSet::default();
    monitored.insert(IFIDX);
    let dynamic = Arc::new(ShardedNeighborMap::new());
    dynamic.insert(key, NeighborEntry { mac: HELD_MAC });

    let af_solicits = AtomicUsize::new(0);
    let kernel_reprobes = AtomicUsize::new(0);

    let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), held: [u8; 6], now_ns: u64| {
        let solicit = |ifindex: i32, target: IpAddr, mac: [u8; 6]| {
            solicit_with_gc_reprobe_hooks(
                map,
                (ifindex, target),
                mac,
                |_, _, _| {
                    af_solicits.fetch_add(1, Ordering::Relaxed);
                    true
                },
                |_, _| {
                    kernel_reprobes.fetch_add(1, Ordering::Relaxed);
                },
            )
        };
        let _ = handle_refused_probe_with_solicit(map, k, held, now_ns, false, &solicit);
    };

    let t0 = 5_000_000_000u64;
    let _ = parse_neighbor_msg_with_verify_at(
        libc::RTM_DELNEIGH,
        &delneigh_v4_body(IFIDX, PEER_V4, ATTACK_MAC, libc::NUD_STALE),
        &monitored,
        &dynamic,
        &verify,
        t0,
    );
    assert_eq!(af_solicits.load(Ordering::Relaxed), 1);
    assert_eq!(
        kernel_reprobes.load(Ordering::Relaxed),
        0,
        "diverged DELNEIGH must NOT trigger kernel re-probe"
    );
}
