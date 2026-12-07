use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

fn pinned_fabric_snap_19489(peer_mac: &str, peer_mac_pinned: bool) -> crate::FabricSnapshot {
    crate::FabricSnapshot {
        name: "fab0".to_string(),
        parent_interface: "ge-0/0/0".to_string(),
        parent_linux_name: "ge-0-0-0".to_string(),
        parent_ifindex: 21,
        parent_unbindable: false,
        overlay_linux_name: "fab0".to_string(),
        overlay_ifindex: 101,
        rx_queues: 2,
        peer_address: "10.99.13.2".to_string(),
        local_mac: "02:bf:72:ff:00:01".to_string(),
        peer_mac: peer_mac.to_string(),
        peer_mac_pinned,
        up: true,
        link_authenticated: false,
    }
}

#[test]
fn resolve_fabric_links_pinned_empty_peer_mac_refuses_dynamic_neighbor_fallback_19489() {
    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2));
    let intruder_mac = [0x18, 0xe8, 0x29, 0x2c, 0x13, 0x7a];
    let pinned_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0b];

    let dynamic = Arc::new(ShardedNeighborMap::default());
    dynamic.insert((101, peer_ip), NeighborEntry { mac: intruder_mac });
    dynamic.insert((21, peer_ip), NeighborEntry { mac: intruder_mac });
    let egress = FastMap::default();

    // Pinned + empty peer_mac: must fail closed (UnresolvedPeerMac), NEVER
    // installing the intruder MAC from dynamic_neighbors.
    let pinned_empty = vec![pinned_fabric_snap_19489("", true)];
    let (links, skips) = resolve_fabric_links_from_snapshots(&pinned_empty, &egress, &dynamic);
    assert!(
        links.is_empty(),
        "pinned empty peer_mac fell back to poisoned dynamic_neighbors: {links:?}"
    );
    assert_eq!(skips.len(), 1);
    assert_eq!(skips[0].reason, FabricSkipReason::UnresolvedPeerMac);

    // Control: pinned + explicit peer_mac installs the pinned MAC even when
    // dynamic_neighbors holds the intruder MAC.
    let pinned_resolved = vec![pinned_fabric_snap_19489("02:00:00:00:00:0b", true)];
    let (links, skips) = resolve_fabric_links_from_snapshots(&pinned_resolved, &egress, &dynamic);
    assert!(skips.is_empty(), "unexpected skips: {skips:?}");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].peer_mac, pinned_mac);

    // Control: unpinned (peer_mac_pinned=false) retains legacy dynamic fallback.
    let unpinned = vec![pinned_fabric_snap_19489("", false)];
    let (links, skips) = resolve_fabric_links_from_snapshots(&unpinned, &egress, &dynamic);
    assert!(skips.is_empty(), "unexpected skips: {skips:?}");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].peer_mac, intruder_mac);
}

#[test]
fn populate_fabrics_pinned_empty_peer_mac_refuses_state_neighbor_fallback_19489() {
    let intruder_mac_str = "18:e8:29:2c:13:7a";
    let intruder_mac = [0x18, 0xe8, 0x29, 0x2c, 0x13, 0x7a];
    let poisoned_neighbors = vec![
        crate::NeighborSnapshot {
            interface: "fab0".to_string(),
            ifindex: 101,
            family: "inet".to_string(),
            ip: "10.99.13.2".to_string(),
            mac: intruder_mac_str.to_string(),
            state: "reachable".to_string(),
            router: false,
            link_local: false,
        },
        crate::NeighborSnapshot {
            interface: "ge-0-0-0".to_string(),
            ifindex: 21,
            family: "inet".to_string(),
            ip: "10.99.13.2".to_string(),
            mac: intruder_mac_str.to_string(),
            state: "reachable".to_string(),
            router: false,
            link_local: false,
        },
    ];

    // Pinned + empty peer_mac: populate_fabrics must fail closed instead of
    // adopting intruder MAC from state.neighbors.
    let mut pinned_snap = crate::ConfigSnapshot::default();
    pinned_snap.neighbors = poisoned_neighbors.clone();
    pinned_snap.fabrics = vec![pinned_fabric_snap_19489("", true)];
    let pinned_state = crate::afxdp::forwarding_build::build_forwarding_state(&pinned_snap);
    assert!(
        pinned_state.fabrics.is_empty(),
        "populate_fabrics fell back to poisoned state.neighbors despite peer_mac_pinned=true: {:?}",
        pinned_state.fabrics
    );
    assert_eq!(pinned_state.fabric_skips.len(), 1);
    assert_eq!(
        pinned_state.fabric_skips[0].reason,
        FabricSkipReason::UnresolvedPeerMac
    );

    // Control: unpinned (peer_mac_pinned=false) keeps legacy state.neighbors fallback.
    let mut unpinned_snap = crate::ConfigSnapshot::default();
    unpinned_snap.neighbors = poisoned_neighbors;
    unpinned_snap.fabrics = vec![pinned_fabric_snap_19489("", false)];
    let unpinned_state = crate::afxdp::forwarding_build::build_forwarding_state(&unpinned_snap);
    assert_eq!(unpinned_state.fabrics.len(), 1);
    assert_eq!(unpinned_state.fabrics[0].peer_mac, intruder_mac);

    // Rolling-upgrade serde compatibility: JSON omitting peer_mac_pinned decodes false.
    let legacy_json = r#"{"name":"fab0","parent_ifindex":21,"peer_address":"10.99.13.2","local_mac":"02:bf:72:ff:00:01","peer_mac":""}"#;
    let decoded: crate::FabricSnapshot =
        serde_json::from_str(legacy_json).expect("decode legacy FabricSnapshot");
    assert!(!decoded.peer_mac_pinned);
}
