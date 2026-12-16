//! #20081: reconcile teardown + neighbor monitor first-dump must not launder a
//! refused spoofed ARP/NA MAC through the #13951/#16555 fence.

use super::*;
use crate::afxdp::neighbor::{parse_neighbor_msg_with_verify_at, NeighborMsgEffect};

const IFIDX: i32 = 22;
const GW_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 1);
const GW_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 80, 0, 0, 0, 0, 1);
const MAC_G: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const MAC_SPOOF_A: [u8; 6] = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
const MAC_REAL_G2: [u8; 6] = [0x02, 0xca, 0xfe, 0x00, 0x00, 0x02];

fn newneigh_v4_body(ifindex: i32, ip: Ipv4Addr, mac: [u8; 6], state: u16) -> Vec<u8> {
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

fn newneigh_v6_body(ifindex: i32, ip: Ipv6Addr, mac: [u8; 6], state: u16) -> Vec<u8> {
    let mut body = vec![0u8; 12];
    body[0] = libc::AF_INET6 as u8;
    body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    body[8..10].copy_from_slice(&state.to_ne_bytes());
    body.extend_from_slice(&20u16.to_ne_bytes());
    body.extend_from_slice(&1u16.to_ne_bytes());
    body.extend_from_slice(&ip.octets());
    body.extend_from_slice(&10u16.to_ne_bytes());
    body.extend_from_slice(&2u16.to_ne_bytes());
    body.extend_from_slice(&mac);
    body.extend_from_slice(&[0u8; 2]);
    body
}

#[test]
fn reconcile_reseed_prevents_first_dump_spoof_laundering_v4_and_v6_20081() {
    let mut monitored = FastSet::default();
    monitored.insert(IFIDX);

    let key_v4 = (IFIDX, IpAddr::V4(GW_V4));
    let key_v6 = (IFIDX, IpAddr::V6(GW_V6));
    let mut forwarding = ForwardingState::default();
    forwarding.neighbors.insert(key_v4, NeighborEntry { mac: MAC_G });
    forwarding.neighbors.insert(key_v6, NeighborEntry { mac: MAC_G });

    // Simulate reconcile teardown clearing dynamic shards, followed by the #20081
    // re-seed from held `forwarding.neighbors` before the monitor's first dump.
    let dynamic = Arc::new(ShardedNeighborMap::new());
    let held_seed: Vec<(i32, IpAddr, NeighborEntry, bool)> = forwarding
        .neighbors
        .iter()
        .map(|(&(i, ip), &e)| (i, ip, e, false))
        .collect();
    dynamic.seed_held_neighbors_if_absent(&held_seed);

    let noop_verify = |_: &ShardedNeighborMap, _: (i32, IpAddr), _: [u8; 6], _: u64| {};
    let t0 = 10_000_000_000u64;

    // Monitor first dump delivers spoofed kernel MAC A for both IPv4 and IPv6.
    assert_eq!(
        parse_neighbor_msg_with_verify_at(
            libc::RTM_NEWNEIGH,
            &newneigh_v4_body(IFIDX, GW_V4, MAC_SPOOF_A, libc::NUD_REACHABLE),
            &monitored,
            &dynamic,
            &noop_verify,
            t0,
        ),
        NeighborMsgEffect::None,
        "first dump spoofed IPv4 MAC A must be refused against seeded G"
    );
    assert_eq!(
        parse_neighbor_msg_with_verify_at(
            libc::RTM_NEWNEIGH,
            &newneigh_v6_body(IFIDX, GW_V6, MAC_SPOOF_A, libc::NUD_REACHABLE),
            &monitored,
            &dynamic,
            &noop_verify,
            t0,
        ),
        NeighborMsgEffect::None,
        "first dump spoofed IPv6 MAC A must be refused against seeded G"
    );
    assert_eq!(dynamic.get(&key_v4).map(|e| e.mac), Some(MAC_G));
    assert_eq!(dynamic.get(&key_v6).map(|e| e.mac), Some(MAC_G));

    // Subsequent manager/snapshot update carrying kernel MAC A must STILL defend G!
    assert_eq!(
        crate::afxdp::forwarding_build::fenced_neighbor_mac(
            Some(&forwarding),
            Some(&dynamic),
            key_v4,
            MAC_SPOOF_A,
            false,
        ),
        MAC_G,
        "IPv4 fence must NOT launder first-dump spoof A over held G"
    );
    assert_eq!(
        crate::afxdp::forwarding_build::fenced_neighbor_mac(
            Some(&forwarding),
            Some(&dynamic),
            key_v6,
            MAC_SPOOF_A,
            false,
        ),
        MAC_G,
        "IPv6 fence must NOT launder first-dump spoof A over held G"
    );

    // Positive control: a genuinely solicited probe for G2 is accepted and updates cleanly.
    dynamic.record_neighbor_probe(key_v4, t0 + 1_000_000);
    assert_eq!(
        parse_neighbor_msg_with_verify_at(
            libc::RTM_NEWNEIGH,
            &newneigh_v4_body(IFIDX, GW_V4, MAC_REAL_G2, libc::NUD_REACHABLE),
            &monitored,
            &dynamic,
            &noop_verify,
            t0 + 2_000_000,
        ),
        NeighborMsgEffect::Upserted,
        "genuinely solicited replacement G2 must still be accepted"
    );
    assert_eq!(
        crate::afxdp::forwarding_build::fenced_neighbor_mac(
            Some(&forwarding),
            Some(&dynamic),
            key_v4,
            MAC_REAL_G2,
            false,
        ),
        MAC_REAL_G2
    );
}
