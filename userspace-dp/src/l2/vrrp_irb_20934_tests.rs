use super::forward::{
    evaluate_l2_ingress, evaluate_l3_to_bvi_egress, evaluate_l3_to_bvi_egress_with_origin,
};
use super::is_bvi_local_control_frame;
use super::*;
use crate::protocol::{
    BridgeDomainSnapshot, BridgeMemberSnapshot, BridgeVrrpGroupSnapshot, ConfigSnapshot,
    InterfaceAddressSnapshot, InterfaceSnapshot, L2FilterSnapshot, L2FilterTermSnapshot,
};
use std::net::{Ipv4Addr, Ipv6Addr};

fn make_arp_req(sender_mac: [u8; 6], sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    let mut f = vec![0u8; 42];
    f[0..6].copy_from_slice(&[0xff; 6]);
    f[6..12].copy_from_slice(&sender_mac);
    f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    f[14..16].copy_from_slice(&1u16.to_be_bytes());
    f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    f[18] = 6;
    f[19] = 4;
    f[20..22].copy_from_slice(&1u16.to_be_bytes());
    f[22..28].copy_from_slice(&sender_mac);
    f[28..32].copy_from_slice(&sender_ip);
    f[38..42].copy_from_slice(&target_ip);
    f
}

fn make_vrrp_v4_frame(src_mac: [u8; 6]) -> Vec<u8> {
    let mut f = vec![0u8; 54];
    f[0..6].copy_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0x12]);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45; // IPv4
    f[22] = 255; // TTL = 255
    f[23] = 112; // VRRP
    f[30..34].copy_from_slice(&[224, 0, 0, 18]); // VRRP IPv4 multicast dst
    f
}

fn make_icmpv6_ns_frame(src_mac: [u8; 6]) -> Vec<u8> {
    let mut f = vec![0u8; 78];
    f[0..6].copy_from_slice(&[0x33, 0x33, 0xff, 0x00, 0x00, 0x01]);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    f[14] = 0x60; // IPv6
    f[20] = 58; // ICMPv6
    f[21] = 255; // HopLimit = 255
    f[54] = 135; // Neighbor Solicitation
    f
}

#[test]
fn bvi_vrrp_active_vs_backup_vmac_arp_and_fdb_20934() {
    let mut snap = ConfigSnapshot::default();
    snap.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/1.0".into(),
        linux_name: "ge-0-0-1".into(),
        ifindex: 11,
        hardware_addr: "02:aa:bb:cc:dd:01".into(),
        ..Default::default()
    });
    snap.interfaces.push(InterfaceSnapshot {
        name: "irb.100".into(),
        ifindex: 60100,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.100.0.2/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    snap.bridge_domains.push(BridgeDomainSnapshot {
        name: "bd100".into(),
        routing_interface: "irb.100".into(),
        irb_ifindex: 60100,
        members: vec![
            BridgeMemberSnapshot {
                name: "ge-0/0/1.0".into(),
                linux_name: "ge-0-0-1".into(),
                ifindex: 11,
                bind_ifindex: 11,
                ..Default::default()
            },
            BridgeMemberSnapshot {
                name: "ge-0/0/2.0".into(),
                linux_name: "ge-0-0-2".into(),
                ifindex: 12,
                bind_ifindex: 12,
                ..Default::default()
            },
        ],
        vrrp_groups: vec![
            BridgeVrrpGroupSnapshot {
                vrid: 10,
                is_ipv6: false,
                active: true,
                accept_data: true,
                virtual_mac: "00:00:5e:00:01:0a".into(),
                vips: vec!["10.100.0.1".into()],
            },
            BridgeVrrpGroupSnapshot {
                vrid: 20,
                is_ipv6: false,
                active: false,
                accept_data: true,
                virtual_mac: "00:00:5e:00:01:14".into(),
                vips: vec!["10.100.0.20".into()],
            },
        ],
        ..Default::default()
    });

    let runtime = SharedL2Runtime::new();
    let state = build::build_l2_state(&snap, &runtime);
    runtime.reconcile_state(&state, 1_000_000_000);
    let bd = &state.domains[0];
    let bvi = bd.bvi.as_ref().expect("bvi compiled");
    let vmac_active = [0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a];
    let vmac_backup = [0x00, 0x00, 0x5e, 0x00, 0x01, 0x14];

    // Active vMAC must be installed as static BVI FDB entry; backup vMAC must NOT.
    assert!(matches!(
        runtime.fib.lookup(bd.bd_id, vmac_active),
        Some((L2Endpoint::Bvi { irb_ifindex: 60100 }, true))
    ));
    assert!(runtime.fib.lookup(bd.bd_id, vmac_backup).is_none());

    // Unicast frame to Active vMAC terminates at BVI; frame to Backup vMAC does NOT terminate at BVI.
    let host_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mut to_active = vec![0u8; 64];
    to_active[0..6].copy_from_slice(&vmac_active);
    to_active[6..12].copy_from_slice(&host_mac);
    to_active[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let act = evaluate_l2_ingress(&state, &runtime, 11, 0, &to_active, 2_000_000_000, |_| true);
    assert!(matches!(
        act,
        L2IngressAction::BviTerminate {
            irb_ifindex: 60100,
            ..
        }
    ));

    let mut to_backup = to_active.clone();
    to_backup[0..6].copy_from_slice(&vmac_backup);
    let act_bkp = evaluate_l2_ingress(&state, &runtime, 11, 0, &to_backup, 2_000_000_000, |_| true);
    assert!(!matches!(act_bkp, L2IngressAction::BviTerminate { .. }));

    // ARP for Active VIP answers with Active vMAC; ARP for Backup VIP is NOT answered by BVI.
    let arp_active = make_arp_req(host_mac, [10, 100, 0, 50], [10, 100, 0, 1]);
    let act_arp = evaluate_l2_ingress(&state, &runtime, 11, 0, &arp_active, 2_000_000_000, |_| true);
    match act_arp {
        L2IngressAction::FloodTx {
            bvi_punt: Some(punt),
            ..
        } => {
            let reply = punt.control_reply.expect("ARP reply for active VRRP VIP");
            assert_eq!(&reply.frame_bytes.as_slice()[6..12], &vmac_active);
            assert_eq!(&reply.frame_bytes.as_slice()[22..28], &vmac_active);
        }
        other => panic!("expected FloodTx with BVI ARP reply, got {other:?}"),
    }

    let arp_backup = make_arp_req(host_mac, [10, 100, 0, 50], [10, 100, 0, 20]);
    let act_arp_bkp =
        evaluate_l2_ingress(&state, &runtime, 11, 0, &arp_backup, 2_000_000_000, |_| true);
    match act_arp_bkp {
        L2IngressAction::FloodTx {
            bvi_punt: Some(punt),
            ..
        } => {
            assert!(
                punt.control_reply.is_none(),
                "BACKUP VRRP VIP must not be ARP-replied by BVI"
            );
        }
        other => panic!("expected FloodTx without ARP reply, got {other:?}"),
    }

    // Demote VRID 10 to BACKUP -> static FDB entry for vmac_active must be swept.
    snap.bridge_domains[0].vrrp_groups[0].active = false;
    let state2 = build::build_l2_state(&snap, &runtime);
    runtime.reconcile_state(&state2, 3_000_000_000);
    assert!(runtime.fib.lookup(bd.bd_id, vmac_active).is_none());

    // Verify non-colliding BVI MAC seed produces distinct MACs for distinct member NIC MACs.
    let mac_a = L2State::derive_bvi_mac_with_seed("bd100", Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]));
    let mac_b = L2State::derive_bvi_mac_with_seed("bd100", Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02]));
    assert_ne!(mac_a, mac_b);
    assert_eq!(bvi.mac, mac_a);
}

#[test]
fn bvi_vrrp_advert_and_garp_flood_bypass_output_acl_20934() {
    let mut snap = ConfigSnapshot::default();
    snap.l2_filters.push(L2FilterSnapshot {
        name: "deny-all-out".into(),
        terms: vec![L2FilterTermSnapshot {
            name: "drop".into(),
            action: "discard".into(),
            ..Default::default()
        }],
    });
    snap.bridge_domains.push(BridgeDomainSnapshot {
        name: "bd100".into(),
        routing_interface: "irb.100".into(),
        irb_ifindex: 60100,
        bvi_mac: "02:bf:bd:00:01:00".into(),
        filter_output: "deny-all-out".into(),
        members: vec![
            BridgeMemberSnapshot {
                name: "ge-0/0/1.0".into(),
                ifindex: 11,
                bind_ifindex: 11,
                ..Default::default()
            },
            BridgeMemberSnapshot {
                name: "ge-0/0/2.0".into(),
                ifindex: 12,
                bind_ifindex: 12,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let runtime = SharedL2Runtime::new();
    let state = build::build_l2_state(&snap, &runtime);
    runtime.reconcile_state(&state, 1_000_000_000);

    let vrrp_frame = make_vrrp_v4_frame([0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a]);
    assert!(is_bvi_local_control_frame(&vrrp_frame));

    // Locally originated VRRP advert bypasses output ACL and floods to all bridge members.
    let res = evaluate_l3_to_bvi_egress_with_origin(
        &state,
        &runtime,
        60100,
        &vrrp_frame,
        2_000_000_000,
        |_| true,
        true,
    );
    match res {
        L3ToBviAction::FloodTx { targets, .. } => {
            assert_eq!(targets.len(), 2, "local VRRP advert must flood to all bridge members bypassing output ACL");
        }
        other => panic!("expected FloodTx for local VRRP advert, got {other:?}"),
    }

    // Transit (locally_originated = false) proto-112 VRRP and ICMPv6-135 MUST be BLOCKED by output ACL!
    let res_transit_vrrp =
        evaluate_l3_to_bvi_egress(&state, &runtime, 60100, &vrrp_frame, 2_000_000_000, |_| true);
    assert!(
        matches!(res_transit_vrrp, L3ToBviAction::Drop(L2DropReason::NoMembers)),
        "transit proto-112 frame must NOT bypass output ACL, got {res_transit_vrrp:?}"
    );
    let ns_frame = make_icmpv6_ns_frame([0x02, 0xbf, 0xbd, 0x00, 0x01, 0x00]);
    assert!(is_bvi_local_control_frame(&ns_frame));
    let res_transit_ns =
        evaluate_l3_to_bvi_egress(&state, &runtime, 60100, &ns_frame, 2_000_000_000, |_| true);
    assert!(
        matches!(res_transit_ns, L3ToBviAction::Drop(L2DropReason::NoMembers)),
        "transit ICMPv6-135 frame must NOT bypass output ACL, got {res_transit_ns:?}"
    );

    // Spoofed proto-112 (wrong TTL or unicast dst) MUST NOT pass is_bvi_local_control_frame even if local.
    let mut bad_ttl_vrrp = vrrp_frame.clone();
    bad_ttl_vrrp[22] = 64;
    assert!(!is_bvi_local_control_frame(&bad_ttl_vrrp));
    let mut bad_dst_vrrp = vrrp_frame.clone();
    bad_dst_vrrp[30..34].copy_from_slice(&[10, 0, 0, 1]);
    assert!(!is_bvi_local_control_frame(&bad_dst_vrrp));

    // Locally originated known-unicast ARP probe MUST also bypass output ACL.
    let host_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let bd = &state.domains[0];
    let _ = runtime.fib.learn(
        bd.bd_id,
        host_mac,
        L2Endpoint::LocalPort {
            ifindex: 11,
            bind_ifindex: 11,
            vlan_id: 0,
            redundancy_group: 0,
            split_horizon_group: 0,
        },
        1_000_000_000,
    );
    let mut unicast_arp = make_arp_req([0x02, 0xbf, 0xbd, 0x00, 0x01, 0x00], [10, 100, 0, 1], [10, 100, 0, 50]);
    unicast_arp[0..6].copy_from_slice(&host_mac);
    let res_unicast_arp = evaluate_l3_to_bvi_egress_with_origin(
        &state,
        &runtime,
        60100,
        &unicast_arp,
        2_000_000_000,
        |_| true,
        true,
    );
    assert!(
        matches!(res_unicast_arp, L3ToBviAction::UnicastTx(_)),
        "local unicast ARP probe must bypass output ACL, got {res_unicast_arp:?}"
    );

    // Ordinary routed IPv4 frame (proto TCP=6) MUST still be blocked by deny-all-out.
    let mut data_frame = make_vrrp_v4_frame([0x02, 0xbf, 0xbd, 0x00, 0x01, 0x00]);
    data_frame[0..6].copy_from_slice(&[0xff; 6]);
    data_frame[23] = 6; // TCP
    assert!(!is_bvi_local_control_frame(&data_frame));
    let res_data = evaluate_l3_to_bvi_egress_with_origin(
        &state,
        &runtime,
        60100,
        &data_frame,
        2_000_000_000,
        |_| true,
        true,
    );
    assert!(matches!(res_data, L3ToBviAction::Drop(L2DropReason::NoMembers)));

    // Silence unused imports if needed.
    let _ = (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
}
