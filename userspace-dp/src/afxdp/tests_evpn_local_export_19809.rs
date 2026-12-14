//! Coordinator-level unit test for `#19809` locally learned AF_XDP bridge MAC export.

use super::{Coordinator, monotonic_nanos};
use crate::l2::build::build_l2_state;
use crate::l2::vxlan::VXLAN_DEFAULT_PORT;
use crate::l2::{L2Endpoint, SharedL2Runtime};
use crate::protocol::{
    BridgeDomainSnapshot, BridgeMemberSnapshot, BridgeStaticMacSnapshot, BridgeVxlanSnapshot,
    ConfigSnapshot, EvpnDomainSyncSnapshot, EvpnRemoteMacSnapshot,
};
use std::sync::Arc;

#[test]
fn export_local_evpn_fdb_scopes_to_evpn_domains_19809() {
    let mut coord = Coordinator::new();
    let snap = ConfigSnapshot {
        bridge_domains: vec![
            BridgeDomainSnapshot {
                name: "bd-evpn".into(),
                vlan_ids: vec![100],
                routing_interface: "irb.100".into(),
                irb_ifindex: 60100,
                bvi_mac: "02:bf:bd:00:01:00".into(),
                members: vec![BridgeMemberSnapshot {
                    name: "ge-0/0/1.0".into(),
                    ifindex: 10,
                    bind_ifindex: 10,
                    vlan_id: 100,
                    mtu: 1500,
                    redundancy_group: 2,
                    link_up: Some(true),
                    ..Default::default()
                }],
                static_macs: vec![BridgeStaticMacSnapshot {
                    mac: "02:aa:00:00:00:99".into(),
                    interface: "ge-0/0/1.0".into(),
                    vlan_id: 100,
                }],
                vxlan: Some(BridgeVxlanSnapshot {
                    vni: 10100,
                    local_vtep: "10.255.0.1".into(),
                    dst_port: VXLAN_DEFAULT_PORT,
                    underlay_rg: 1,
                    evpn_enabled: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
            BridgeDomainSnapshot {
                name: "bd-plain".into(),
                vlan_ids: vec![200],
                members: vec![BridgeMemberSnapshot {
                    name: "ge-0/0/2.0".into(),
                    ifindex: 20,
                    bind_ifindex: 20,
                    vlan_id: 200,
                    mtu: 1500,
                    link_up: Some(true),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let rt = Arc::new(SharedL2Runtime::new());
    let l2_state = build_l2_state(&snap, &rt);
    let now_ns = monotonic_nanos();
    rt.reconcile_state(&l2_state, now_ns);
    rt.sync_evpn_domains(
        &l2_state,
        &[EvpnDomainSyncSnapshot {
            bridge_domain: "bd-evpn".into(),
            vni: 10100,
            remote_vteps: vec!["10.255.0.2".into()],
            remote_macs: vec![EvpnRemoteMacSnapshot {
                mac: "02:bb:00:00:00:02".into(),
                remote_vtep: "10.255.0.2".into(),
                vni: 10100,
            }],
        }],
        now_ns,
    );

    let evpn_bd_id = l2_state.domain_id_by_name("bd-evpn").unwrap();
    let plain_bd_id = l2_state.domain_id_by_name("bd-plain").unwrap();
    rt.fib.learn(
        evpn_bd_id,
        [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01],
        L2Endpoint::LocalPort {
            ifindex: 10,
            bind_ifindex: 10,
            vlan_id: 100,
            redundancy_group: 2,
            split_horizon_group: 0,
        },
        now_ns,
    );
    rt.fib.learn(
        evpn_bd_id,
        [0x02, 0xaa, 0x00, 0x00, 0x00, 0x02],
        L2Endpoint::LocalPort {
            ifindex: 10,
            bind_ifindex: 10,
            vlan_id: 100,
            redundancy_group: 0,
            split_horizon_group: 0,
        },
        now_ns,
    );
    rt.fib.learn(
        plain_bd_id,
        [0x02, 0xcc, 0x00, 0x00, 0x00, 0x01],
        L2Endpoint::LocalPort {
            ifindex: 20,
            bind_ifindex: 20,
            vlan_id: 200,
            redundancy_group: 0,
            split_horizon_group: 0,
        },
        now_ns,
    );

    coord.forwarding.l2 = l2_state;
    coord.forwarding.l2_runtime = rt;
    coord.publish_runtime_view();

    let (exported, truncated) = coord.export_local_evpn_fdb(None, 0);
    assert!(!truncated);
    assert_eq!(
        exported.len(),
        2,
        "must export only dynamic local MACs on EVPN domains"
    );
    assert_eq!(exported[0].bridge_domain, "bd-evpn");
    assert_eq!(exported[0].vni, 10100);
    assert_eq!(exported[0].mac, "02:aa:00:00:00:01");
    assert_eq!(exported[0].interface, "ge-0/0/1.0");
    assert_eq!(exported[0].redundancy_group, 2);
    assert_eq!(exported[1].mac, "02:aa:00:00:00:02");
    assert_eq!(exported[1].redundancy_group, 1);

    let (limited, trunc) = coord.export_local_evpn_fdb(Some("bd-evpn"), 1);
    assert!(trunc);
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].mac, "02:aa:00:00:00:01");

    let (empty, trunc) = coord.export_local_evpn_fdb(Some("nonexistent"), 0);
    assert!(!trunc);
    assert!(empty.is_empty());
}
