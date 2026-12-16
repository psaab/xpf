//! Campaign 2 regression tests for `userspace-dp/src/l2` (#19990, #20028, #20413).

use super::acl::{L2AclVerdict, L2FrameFields};
use super::build::build_l2_state;
use super::*;
use crate::protocol::{
    ConfigSnapshot, L2FilterSnapshot, L2FilterTermSnapshot, PolicerSnapshot,
};

fn eth_frame(dst: [u8; 6], src: [u8; 6], vlan: Option<u16>, payload_len: usize) -> Vec<u8> {
    let mut f = Vec::with_capacity(18 + payload_len);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    if let Some(vid) = vlan {
        f.extend_from_slice(&0x8100u16.to_be_bytes());
        f.extend_from_slice(&vid.to_be_bytes());
    }
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.resize(f.len() + payload_len.max(20), 0);
    f
}

#[test]
fn l2_pps_policer_enforces_packet_rate_and_mark_only_policer_does_not_discard_19990() {
    let snap = ConfigSnapshot {
        policers: vec![
            PolicerSnapshot {
                name: "pps-discard".into(),
                bandwidth_bps: 0,
                burst_bytes: 0,
                discard_excess: true,
                then_action: String::new(),
                pps_limit: 10,
                burst_packets: 2,
            },
            PolicerSnapshot {
                name: "byte-mark-only".into(),
                bandwidth_bps: 8_000, // 1000 B/s
                burst_bytes: 100,
                discard_excess: false,
                then_action: "loss-priority high".into(),
                pps_limit: 0,
                burst_packets: 0,
            },
        ],
        l2_filters: vec![
            L2FilterSnapshot {
                name: "f-pps".into(),
                terms: vec![L2FilterTermSnapshot {
                    name: "t1".into(),
                    action: "accept".into(),
                    policer_name: "pps-discard".into(),
                    ..Default::default()
                }],
            },
            L2FilterSnapshot {
                name: "f-mark".into(),
                terms: vec![L2FilterTermSnapshot {
                    name: "t1".into(),
                    action: "accept".into(),
                    policer_name: "byte-mark-only".into(),
                    ..Default::default()
                }],
            },
        ],
        ..Default::default()
    };

    let rt = SharedL2Runtime::new();
    let state = build_l2_state(&snap, &rt);

    // 1. PPS policer (10 pps, burst 2, discard_excess=true): 2 frames pass, 3rd discards,
    //    then after 100ms (1 token refilled) 1 frame passes again — regardless of frame size.
    let f_pps = state.acls.filter_index("f-pps").unwrap();
    let jumbo = eth_frame([0xff; 6], [0x02, 1, 2, 3, 4, 5], None, 1400);
    let fields_jumbo = L2FrameFields::parse(&jumbo).unwrap();
    let t0 = 1_000_000_000u64;
    assert_eq!(state.acls.evaluate(f_pps, &fields_jumbo, t0), L2AclVerdict::Accept);
    assert_eq!(state.acls.evaluate(f_pps, &fields_jumbo, t0), L2AclVerdict::Accept);
    assert_eq!(
        state.acls.evaluate(f_pps, &fields_jumbo, t0),
        L2AclVerdict::PolicerDiscard,
        "PPS policer must not compile as unlimited and must discard excess packets"
    );
    // 100ms later at 10 pps -> 1 packet token refilled.
    assert_eq!(
        state.acls.evaluate(f_pps, &fields_jumbo, t0 + 100_000_000),
        L2AclVerdict::Accept
    );
    assert_eq!(
        state.acls.evaluate(f_pps, &fields_jumbo, t0 + 100_000_000),
        L2AclVerdict::PolicerDiscard
    );

    // 2. Mark-only byte policer (discard_excess=false, then_action="loss-priority high"):
    //    must meter excess packets WITHOUT returning PolicerDiscard.
    let f_mark = state.acls.filter_index("f-mark").unwrap();
    let small = eth_frame([0x02, 9, 9, 9, 9, 9], [0x02, 1, 2, 3, 4, 6], None, 70);
    let fields_small = L2FrameFields::parse(&small).unwrap();
    assert_eq!(state.acls.evaluate(f_mark, &fields_small, t0), L2AclVerdict::Accept);
    // Second 84-byte frame exceeds 100-byte burst, but mark-only MUST still Accept!
    assert_eq!(
        state.acls.evaluate(f_mark, &fields_small, t0),
        L2AclVerdict::Accept,
        "mark-only L2 policer must not discard excess frames"
    );
    let p_mark = &state.acls.policers[*state.acls.policer_by_name.get("byte-mark-only").unwrap()];
    assert_eq!(p_mark.conform_packets.load(Ordering::Relaxed), 1);
    assert_eq!(p_mark.exceed_packets.load(Ordering::Relaxed), 1);
}

#[test]
fn multi_vlan_bridge_domain_isolates_fdb_and_bum_flooding_per_vlan_20028() {
    use crate::protocol::{BridgeDomainSnapshot, BridgeMemberSnapshot};

    let mk_member = |name: &str, ifx: i32, vid: i32| BridgeMemberSnapshot {
        name: name.into(),
        ifindex: ifx,
        bind_ifindex: ifx,
        vlan_id: vid,
        native_vlan_id: 0,
        mtu: 1500,
        redundancy_group: 0,
        split_horizon_group: 0,
        filter_input: String::new(),
        filter_output: String::new(),
        link_up: Some(true),
        ..Default::default()
    };

    let snap = ConfigSnapshot {
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd-multi".into(),
            vlan_ids: vec![100, 200],
            members: vec![
                mk_member("ge-0/0/1.0", 11, 100),
                mk_member("ge-0/0/1.0", 11, 200),
                mk_member("ge-0/0/2.0", 12, 100),
                mk_member("ge-0/0/2.0", 12, 200),
            ],
            ..Default::default()
        }],
        ..Default::default()
    };

    let rt = SharedL2Runtime::new();
    let state = build_l2_state(&snap, &rt);
    assert_eq!(state.domains.len(), 2, "multi-VLAN BD must expand into one logical domain per VID");

    let mac_a = [0x02, 0xaa, 0x00, 0x00, 0x01, 0x00];
    let mac_b = [0x02, 0xbb, 0x00, 0x00, 0x02, 0x00];
    let t0 = 10_000_000_000u64;

    // 1. Broadcast on port 11 VLAN 100 must flood ONLY to port 12 VLAN 100 (never VLAN 200).
    let bum_100 = eth_frame([0xff; 6], mac_a, Some(100), 64);
    match evaluate_l2_ingress(&state, &rt, 11, 100, &bum_100, t0, |_| true) {
        L2IngressAction::FloodTx { targets, .. } => {
            assert_eq!(targets.len(), 1, "VLAN 100 BUM must not leak into VLAN 200");
            assert_eq!(targets[0].bind_ifindex, 12);
            assert_eq!(targets[0].vlan_id, 100);
            assert_eq!(u16::from_be_bytes([targets[0].frame_bytes[14], targets[0].frame_bytes[15]]) & 0x0fff, 100);
        }
        other => panic!("expected FloodTx for VLAN 100 broadcast, got {other:?}"),
    }

    // 2. Unicast to mac_a on port 12 VLAN 200 must NOT see mac_a learned on VLAN 100.
    let uni_200 = eth_frame(mac_a, mac_b, Some(200), 64);
    match evaluate_l2_ingress(&state, &rt, 12, 200, &uni_200, t0 + 1_000, |_| true) {
        L2IngressAction::FloodTx { targets, .. } => {
            assert_eq!(targets.len(), 1);
            assert_eq!(targets[0].bind_ifindex, 11);
            assert_eq!(targets[0].vlan_id, 200);
        }
        other => panic!("VLAN 200 must not switch unicast using VLAN 100 FDB entry, got {other:?}"),
    }

    // 3. Unicast to mac_a on port 12 VLAN 100 switches directly to port 11 VLAN 100.
    let uni_100 = eth_frame(mac_a, mac_b, Some(100), 64);
    match evaluate_l2_ingress(&state, &rt, 12, 100, &uni_100, t0 + 2_000, |_| true) {
        L2IngressAction::UnicastTx(target) => {
            assert_eq!(target.bind_ifindex, 11);
            assert_eq!(target.vlan_id, 100);
        }
        other => panic!("expected UnicastTx within VLAN 100, got {other:?}"),
    }
}
