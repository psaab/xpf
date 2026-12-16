//! #20080: deleting a configured static ARP/ND entry must immediately converge
//! forwarding, dynamic map, and subsequent generations to the kernel's real MAC
//! instead of resurrecting the deleted permanent MAC. Still-configured permanent
//! entries must remain defended against non-permanent spoofed updates.

use super::test_fixtures::nat_snapshot;
use super::*;
use crate::NeighborSnapshot;

const IFIDX: i32 = 12;
const HOST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 77));
const STATIC_MAC_DEL: [u8; 6] = [0x02, 0xde, 0xad, 0x00, 0x00, 0x01];
const REAL_MAC: [u8; 6] = [0x02, 0xca, 0xfe, 0x00, 0x00, 0x02];
const SPOOF_MAC: [u8; 6] = [0x02, 0xba, 0xad, 0x00, 0x00, 0x03];

fn snapshot_with_neighbor(mac: &str, state: &str) -> crate::ConfigSnapshot {
    let mut snap = nat_snapshot();
    snap.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-0.80".into(),
        ifindex: IFIDX,
        family: "inet".into(),
        ip: HOST_IP.to_string(),
        mac: mac.into(),
        state: state.into(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    snap
}

#[test]
fn deleting_static_arp_converges_gen2_and_gen3_to_kernel_real_mac_20080() {
    let key = (IFIDX, HOST_IP);
    let dynamic = ShardedNeighborMap::new();
    let policy_counters = crate::policy::PolicyCounterStore::default();
    let nat_counters = crate::nat::NatCounterStore::default();

    // Gen 1: configured static permanent entry with STATIC_MAC_DEL.
    let gen1_snap = snapshot_with_neighbor("02:de:ad:00:00:01", "permanent");
    let gen1 = crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &gen1_snap,
        &policy_counters,
        &nat_counters,
        None,
        Some(&dynamic),
    )
    .expect("gen1 build");
    assert_eq!(gen1.neighbors.get(&key).map(|e| e.mac), Some(STATIC_MAC_DEL));
    assert!(gen1.parity.is_permanent_neighbor(&key));
    dynamic.sync_permanent_neighbors(&[(IFIDX, HOST_IP, NeighborEntry { mac: STATIC_MAC_DEL })]);
    assert!(dynamic.is_permanent(&key));

    // While still configured permanent, a non-permanent manager update with a
    // spoofed MAC must still be fenced back to STATIC_MAC_DEL.
    assert_eq!(
        crate::afxdp::forwarding_build::fenced_neighbor_mac(
            Some(&gen1),
            Some(&dynamic),
            key,
            SPOOF_MAC,
            false,
        ),
        STATIC_MAC_DEL,
        "non-config update must still defend active permanent static entry"
    );

    // Gen 2: operator deletes static ARP; Go now ships the kernel's real MAC
    // as non-permanent (`reachable`) while dynamic still holds the old permanent
    // marker until post-build sync_permanent_neighbors runs.
    let gen2_snap = snapshot_with_neighbor("02:ca:fe:00:00:02", "reachable");
    let gen2 = crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &gen2_snap,
        &policy_counters,
        &nat_counters,
        Some(&gen1),
        Some(&dynamic),
    )
    .expect("gen2 build");
    assert_eq!(
        gen2.neighbors.get(&key).map(|e| e.mac),
        Some(REAL_MAC),
        "gen2 deleting static ARP must install kernel's REAL_MAC, not resurrect STATIC_MAC_DEL"
    );
    assert!(!gen2.parity.is_permanent_neighbor(&key));
    // Post-build permanent sync removes the withdrawn permanent row from dynamic.
    dynamic.sync_permanent_neighbors(&[]);
    assert!(!dynamic.is_permanent(&key));

    // Gen 3: subsequent snapshot refresh preserves REAL_MAC and never re-pins STATIC_MAC_DEL.
    let gen3 = crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &gen2_snap,
        &policy_counters,
        &nat_counters,
        Some(&gen2),
        Some(&dynamic),
    )
    .expect("gen3 build");
    assert_eq!(
        gen3.neighbors.get(&key).map(|e| e.mac),
        Some(REAL_MAC),
        "gen3 must keep REAL_MAC after static deletion"
    );
}

#[test]
fn deleting_diverged_omitted_static_arp_does_not_resurrect_20080() {
    let key = (IFIDX, HOST_IP);
    let mut coord = Coordinator::new();

    // Gen 1: permanent static entry installed and also present in stored snapshot.
    let gen1_snap = snapshot_with_neighbor("02:de:ad:00:00:01", "permanent");
    coord.forwarding.neighbors.insert(key, NeighborEntry { mac: STATIC_MAC_DEL });
    coord.forwarding.parity.permanent_neighbors.insert(key);
    coord.neighbors.dynamic.insert(key, NeighborEntry { mac: STATIC_MAC_DEL });
    coord.neighbors.dynamic.note_kernel_neighbor_divergence(key, STATIC_MAC_DEL);

    // Gen 2: operator deletes the static ARP entry and it is omitted from gen2's
    // neighbor snapshot (e.g. kernel table went FAILED/omitted). Neither omitted-row
    // retention loop in fence_snapshot_neighbors may resurrect the deleted permanent row.
    let mut gen2_snap = nat_snapshot();
    let changed = coord.fence_snapshot_neighbors(&mut gen2_snap, Some(&gen1_snap.neighbors));
    assert!(!changed, "omitted deleted permanent row must not mutate gen2 snapshot");
    assert!(
        !gen2_snap.neighbors.iter().any(|n| {
            n.ifindex == IFIDX
                && n.ip.parse::<IpAddr>().ok() == Some(HOST_IP)
        }),
        "omitted deleted permanent static entry must not be resurrected by fence_snapshot_neighbors: {:?}",
        gen2_snap.neighbors
    );
}
