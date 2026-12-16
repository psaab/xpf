//! #20103: WCMP bucket rebuild after removing an ECMP member must preserve
//! every surviving member's bucket ownership (zero movement for flows pinned
//! to surviving members) while maintaining exact Hamilton weight shares.

use super::test_fixtures::nat_snapshot;
use super::*;
use crate::afxdp::forwarding::{
    build_wcmp_buckets_v4, build_wcmp_buckets_v4_with_previous, ecmp_candidate_id_v4,
    lookup_forwarding_resolution_inner_ecmp, select_route_next_hop_with_buckets,
};
use crate::{NeighborSnapshot, RouteSnapshot};

fn nh_v4(ifindex: i32, ip: Ipv4Addr, weight: u32) -> RouteNextHopV4 {
    RouteNextHopV4 {
        next_hop: Some(ip),
        ifindex,
        logical_interface_id: ifindex as u64,
        tunnel_endpoint_id: 0,
        link_down: false,
        weight,
    }
}

#[test]
fn wcmp_member_removal_moves_zero_survivor_buckets_equal_and_weighted_20103() {
    let m1 = nh_v4(10, Ipv4Addr::new(192, 0, 2, 1), 1);
    let m2 = nh_v4(11, Ipv4Addr::new(192, 0, 2, 2), 1);
    let m3 = nh_v4(12, Ipv4Addr::new(192, 0, 2, 3), 1);
    let three = vec![m1, m2, m3];
    let two = vec![m1, m2];

    let table3 = build_wcmp_buckets_v4(&three);
    assert_eq!(table3.len(), 256);

    let table2 = build_wcmp_buckets_v4_with_previous(&two, Some((&three, &table3)));
    assert_eq!(table2.len(), 256);

    let mut survivor_kept = 0usize;
    let mut survivor_moved = 0usize;
    let mut counts2 = [0usize; 2];
    for b in 0..256 {
        let old_nh = three[table3.as_slice()[b] as usize];
        let new_idx = table2.as_slice()[b] as usize;
        let new_nh = two[new_idx];
        counts2[new_idx] += 1;
        if old_nh.next_hop != m3.next_hop {
            if old_nh.next_hop == new_nh.next_hop {
                survivor_kept += 1;
            } else {
                survivor_moved += 1;
            }
        }
    }
    assert_eq!(
        survivor_moved, 0,
        "removing member 3 must remap 0 survivor buckets (kept={survivor_kept}, moved={survivor_moved})"
    );
    assert_eq!(counts2, [128, 128], "equal-weight survivors must stay 128/128");

    // Verify flow-hash selection matches across 4096 flow hashes.
    for h in 1..=4096u64 {
        let (old_pick, _) = select_route_next_hop_with_buckets(
            &three,
            Some(&table3),
            h,
            ecmp_candidate_id_v4,
            |n| n.weight,
            |_| true,
            |_| true,
        )
        .unwrap();
        let (new_pick, _) = select_route_next_hop_with_buckets(
            &two,
            Some(&table2),
            h,
            ecmp_candidate_id_v4,
            |n| n.weight,
            |_| true,
            |_| true,
        )
        .unwrap();
        if old_pick.next_hop != m3.next_hop {
            assert_eq!(
                old_pick.next_hop, new_pick.next_hop,
                "flow hash {h} pinned to surviving member moved on removal"
            );
        }
    }
}

#[test]
fn forwarding_state_rebuild_with_previous_preserves_ecmp_survivor_pins_20103() {
    let gw1 = Ipv4Addr::new(172, 16, 80, 11);
    let gw2 = Ipv4Addr::new(172, 16, 80, 12);
    let gw3 = Ipv4Addr::new(172, 16, 80, 13);

    let make_snap = |gws: &[Ipv4Addr]| {
        let mut snap = nat_snapshot();
        for (i, &gw) in gws.iter().enumerate() {
            snap.neighbors.push(NeighborSnapshot {
                interface: "ge-0-0-0.80".into(),
                ifindex: 12,
                family: "inet".into(),
                ip: gw.to_string(),
                mac: format!("02:20:10:03:00:{:02x}", i + 1),
                state: "reachable".into(),
                router: true,
                link_local: false,
                ..Default::default()
            });
        }
        snap.routes.push(RouteSnapshot {
            table: "inet.0".into(),
            family: "inet".into(),
            destination: "198.51.100.0/24".into(),
            preference: 5,
            next_hops: gws
                .iter()
                .map(|gw| format!("{gw}@ge-0-0-0.80"))
                .collect(),
            next_hop_weights: vec![1; gws.len()],
            ..Default::default()
        });
        snap
    };

    let policy_counters = crate::policy::PolicyCounterStore::default();
    let nat_counters = crate::nat::NatCounterStore::default();
    let snap3 = make_snap(&[gw1, gw2, gw3]);
    let state3 = crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &snap3,
        &policy_counters,
        &nat_counters,
        None,
        None,
    )
    .expect("state3");

    let snap2 = make_snap(&[gw1, gw2]);
    let state2 = crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters_previous_and_dynamic(
        &snap2,
        &policy_counters,
        &nat_counters,
        Some(&state3),
        None,
    )
    .expect("state2");

    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    let mut survivor_checked = 0usize;
    for flow_hash in 1..=1024u64 {
        let r3 = lookup_forwarding_resolution_inner_ecmp(&state3, None, dst, None, Some(flow_hash))
            .resolution;
        let r2 = lookup_forwarding_resolution_inner_ecmp(&state2, None, dst, None, Some(flow_hash))
            .resolution;
        if r3.next_hop != Some(IpAddr::V4(gw3)) {
            survivor_checked += 1;
            assert_eq!(
                r3.next_hop, r2.next_hop,
                "flow hash {flow_hash} pinned to surviving next-hop moved after removing gw3"
            );
        }
    }
    assert!(survivor_checked > 500, "expected >500 surviving flows checked");
}
