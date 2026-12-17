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

#[test]
fn wcmp_shrinking_weighted_table_preserves_zero_survivor_movement_v4_v6_20608() {
    use crate::afxdp::forwarding::{
        build_wcmp_buckets_v6_with_previous, ecmp_candidate_id_v6,
    };

    // IPv4: candidate-ID-sorted weights (128, 128, 1) -> 512 buckets (255/255/2).
    // Removing the light weight-1 member must retain 512 buckets (256/256) with
    // ZERO survivor movement across all 512 original bucket indices.
    let mut v4_three = vec![
        nh_v4(10, Ipv4Addr::new(192, 0, 2, 1), 128),
        nh_v4(11, Ipv4Addr::new(192, 0, 2, 2), 128),
        nh_v4(12, Ipv4Addr::new(192, 0, 2, 3), 1),
    ];
    v4_three.sort_by_key(ecmp_candidate_id_v4);
    let light_v4 = v4_three[2];
    let v4_two = vec![v4_three[0], v4_three[1]];
    let table3 = build_wcmp_buckets_v4(&v4_three);
    assert_eq!(table3.len(), 512, "128/128/1 must select 512-bucket table");

    let table2 = build_wcmp_buckets_v4_with_previous(&v4_two, Some((&v4_three, &table3)));
    assert_eq!(
        table2.len(),
        512,
        "#20608: removal migration must retain prior 512-bucket resolution"
    );
    let mut counts_v4 = [0usize; 2];
    let mut moved_v4 = 0usize;
    for b in 0..512 {
        let old_nh = v4_three[table3.as_slice()[b] as usize];
        let new_idx = table2.as_slice()[b] as usize;
        let new_nh = v4_two[new_idx];
        counts_v4[new_idx] += 1;
        if old_nh.next_hop != light_v4.next_hop && old_nh.next_hop != new_nh.next_hop {
            moved_v4 += 1;
        }
    }
    assert_eq!(moved_v4, 0, "#20608: IPv4 removal must move zero survivor buckets");
    assert_eq!(counts_v4, [256, 256], "#20608: IPv4 survivors must get exact 256/256 shares");

    // IPv6: identical 128/128/1 removal test.
    let nh_v6 = |ifindex: i32, ip: Ipv6Addr, weight: u32| RouteNextHopV6 {
        next_hop: Some(ip),
        ifindex,
        logical_interface_id: ifindex as u64,
        tunnel_endpoint_id: 0,
        link_down: false,
        weight,
    };
    let mut v6_three = vec![
        nh_v6(10, "2001:db8::1".parse().unwrap(), 128),
        nh_v6(11, "2001:db8::2".parse().unwrap(), 128),
        nh_v6(12, "2001:db8::3".parse().unwrap(), 1),
    ];
    v6_three.sort_by_key(ecmp_candidate_id_v6);
    let light_v6 = v6_three[2];
    let v6_two = vec![v6_three[0], v6_three[1]];
    let table3_v6 = build_wcmp_buckets_v6_with_previous(&v6_three, None);
    assert_eq!(table3_v6.len(), 512);
    let table2_v6 = build_wcmp_buckets_v6_with_previous(&v6_two, Some((&v6_three, &table3_v6)));
    assert_eq!(table2_v6.len(), 512);
    let mut counts_v6 = [0usize; 2];
    let mut moved_v6 = 0usize;
    for b in 0..512 {
        let old_nh = v6_three[table3_v6.as_slice()[b] as usize];
        let new_idx = table2_v6.as_slice()[b] as usize;
        let new_nh = v6_two[new_idx];
        counts_v6[new_idx] += 1;
        if old_nh.next_hop != light_v6.next_hop && old_nh.next_hop != new_nh.next_hop {
            moved_v6 += 1;
        }
    }
    assert_eq!(moved_v6, 0, "#20608: IPv6 removal must move zero survivor buckets");
    assert_eq!(counts_v6, [256, 256], "#20608: IPv6 survivors must get exact 256/256 shares");
}

#[test]
fn wcmp_prev_route_index_scales_linearly_across_weighted_prefixes_20787() {
    use crate::afxdp::forwarding::{
        WcmpPrevRouteIndex, build_wcmp_buckets_v4_for_route_indexed,
        build_wcmp_buckets_v6_for_route_indexed,
    };

    for n in [512usize, 1024, 2048] {
        let mut prev_fwd = ForwardingState::default();
        let mut v4_routes = Vec::with_capacity(n);
        let th = crate::afxdp::types::ParityForwardingExt::table_name_hash("inet.0");
        for i in 0..n {
            let prefix = PrefixV4::from_net(
                ipnet::Ipv4Net::new(
                    Ipv4Addr::new(10, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 0),
                    24,
                )
                .unwrap(),
            );
            let route = RouteEntryV4 {
                prefix,
                preference: 5,
                discard: false,
                reject: false,
                next_table: String::new(),
                next_hops: vec![
                    nh_v4(10, Ipv4Addr::new(192, 0, 2, 1), 2),
                    nh_v4(11, Ipv4Addr::new(192, 0, 2, 2), 1),
                ],
                flags: crate::afxdp::types::ROUTE_FLAG_HAS_WCMP,
                mtu: 0,
                rule_priority: 0,
            };
            let b = build_wcmp_buckets_v4(&route.next_hops);
            assert!(prev_fwd.parity.register_wcmp_v4_at(th, i, b));
            v4_routes.push(route);
        }
        prev_fwd.routes_v4.insert("inet.0".to_string(), v4_routes.clone());

        let index = WcmpPrevRouteIndex::build_v4("inet.0", &prev_fwd).expect("v4 index");
        let mut visits = 0usize;
        for (i, route) in v4_routes.iter().enumerate() {
            let rebuilt =
                build_wcmp_buckets_v4_for_route_indexed(route, Some(&index), Some(&mut visits));
            assert_eq!(
                rebuilt.as_slice(),
                prev_fwd.parity.wcmp_v4_at("inet.0", i).unwrap().as_slice()
            );
        }
        assert_eq!(
            visits, n,
            "#20787: rebuilding {n} unchanged weighted IPv4 prefixes must visit exactly {n} predecessor rows (not O(N^2))"
        );
    }

    // Overlapping preference-tier control (two routes with same prefix + preference,
    // distinct candidate sets) + IPv6 + cold-build (None) control.
    let mut prev_v6 = ForwardingState::default();
    let th6 = crate::afxdp::types::ParityForwardingExt::table_name_hash("inet6.0");
    let pfx6 = PrefixV6::from_addr_len("2001:db8:42::".parse().unwrap(), 48);
    let r_a = RouteEntryV6 {
        prefix: pfx6,
        preference: 10,
        discard: false,
        reject: false,
        next_table: String::new(),
        next_hops: vec![
            RouteNextHopV6 {
                next_hop: Some("2001:db8::a1".parse().unwrap()),
                ifindex: 10,
                logical_interface_id: 10,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            },
            RouteNextHopV6 {
                next_hop: Some("2001:db8::a2".parse().unwrap()),
                ifindex: 11,
                logical_interface_id: 11,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            },
        ],
        flags: crate::afxdp::types::ROUTE_FLAG_HAS_WCMP,
        mtu: 0,
        rule_priority: 0,
    };
    let r_b = RouteEntryV6 {
        prefix: pfx6,
        preference: 10,
        discard: false,
        reject: false,
        next_table: String::new(),
        next_hops: vec![
            RouteNextHopV6 {
                next_hop: Some("2001:db8::b1".parse().unwrap()),
                ifindex: 12,
                logical_interface_id: 12,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            },
            RouteNextHopV6 {
                next_hop: Some("2001:db8::b2".parse().unwrap()),
                ifindex: 13,
                logical_interface_id: 13,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            },
        ],
        flags: crate::afxdp::types::ROUTE_FLAG_HAS_WCMP,
        mtu: 0,
        rule_priority: 0,
    };
    let ba = build_wcmp_buckets_v6_for_route_indexed(&r_a, None, None);
    let bb = build_wcmp_buckets_v6_for_route_indexed(&r_b, None, None);
    assert!(prev_v6.parity.register_wcmp_v6_at(th6, 0, ba));
    assert!(prev_v6.parity.register_wcmp_v6_at(th6, 1, bb));
    prev_v6
        .routes_v6
        .insert("inet6.0".to_string(), vec![r_a, r_b.clone()]);
    let idx6 = WcmpPrevRouteIndex::build_v6("inet6.0", &prev_v6).expect("v6 index");
    let mut visits6 = 0usize;
    let rebuilt_b =
        build_wcmp_buckets_v6_for_route_indexed(&r_b, Some(&idx6), Some(&mut visits6));
    assert_eq!(visits6, 2, "overlapping tier must check ordered candidates until overlap matches");
    assert_eq!(
        rebuilt_b.as_slice(),
        prev_v6.parity.wcmp_v6_at("inet6.0", 1).unwrap().as_slice()
    );
}
