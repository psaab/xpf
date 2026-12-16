//! #20315: admin-disabled QinQ units must be excluded from `qinq_to_logical`
//! (and cluster-disabled units from `qinq_egress` too) so double-tagged frames
//! on a disabled C-VLAN fail closed at the poll head even when a sibling C-VLAN
//! keeps the parent QinQ-enabled.

use super::test_fixtures::nat_snapshot;
use super::*;
use crate::{InterfaceAddressSnapshot, InterfaceSnapshot};

#[test]
fn admin_disabled_qinq_unit_excluded_from_ingress_map_while_sibling_stays_live_20315() {
    let mut snap = nat_snapshot();
    // Enabled QinQ sibling unit on parent ifindex 11 (S-VLAN 100, C-VLAN 201).
    snap.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/0.201".into(),
        is_unit: Some(true),
        zone: "lan".into(),
        linux_name: "ge-0-0-0.201".into(),
        ifindex: 901,
        parent_ifindex: 11,
        vlan_id: 100,
        inner_vlan_id: 201,
        outer_tpid: 0x88a8,
        mtu: 1500,
        hardware_addr: "02:bf:72:00:02:01".into(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.201.0.1/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    // Cluster-disabled QinQ unit on the SAME parent (S-VLAN 100, C-VLAN 202).
    snap.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/0.202".into(),
        is_unit: Some(true),
        zone: "lan".into(),
        linux_name: "ge-0-0-0.202".into(),
        ifindex: 902,
        parent_ifindex: 11,
        vlan_id: 100,
        inner_vlan_id: 202,
        outer_tpid: 0x88a8,
        admin_disabled: true,
        mtu: 1500,
        hardware_addr: "02:bf:72:00:02:02".into(),
        ..Default::default()
    });
    // Peer-owned locally-disabled RETH QinQ unit (S-VLAN 100, C-VLAN 203):
    // must be fenced on local RX (`qinq_to_logical`) while keeping egress tag.
    snap.interfaces.push(InterfaceSnapshot {
        name: "reth1.203".into(),
        is_unit: Some(true),
        zone: "lan".into(),
        linux_name: "ge-0-0-0.203".into(),
        ifindex: 903,
        parent_ifindex: 11,
        vlan_id: 100,
        inner_vlan_id: 203,
        outer_tpid: 0x88a8,
        admin_disabled: true,
        redundancy_group: 1,
        connected_rg_peer_owned: true,
        mtu: 1500,
        hardware_addr: "02:bf:72:00:02:03".into(),
        ..Default::default()
    });

    let state = build_forwarding_state(&snap);

    assert_eq!(
        state.parity.resolve_qinq_logical(11, 100, 201),
        Some(901),
        "enabled sibling QinQ unit must resolve in qinq_to_logical"
    );
    assert!(
        state.parity.qinq_egress_tag(901).is_some(),
        "enabled sibling QinQ unit must keep qinq_egress tag"
    );
    assert_eq!(
        state.parity.resolve_qinq_logical(11, 100, 202),
        None,
        "cluster-disabled QinQ unit must NOT appear in qinq_to_logical (#20315)"
    );
    assert!(
        state.parity.qinq_egress_tag(902).is_none(),
        "cluster-disabled QinQ unit must NOT appear in qinq_egress (#20315)"
    );
    assert_eq!(
        state.parity.resolve_qinq_logical(11, 100, 203),
        None,
        "peer-owned locally-disabled RETH QinQ unit must still be fenced on local RX"
    );
    assert!(
        state.parity.qinq_egress_tag(903).is_some(),
        "peer-owned locally-disabled RETH QinQ unit retains egress metadata"
    );
}
