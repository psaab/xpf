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
