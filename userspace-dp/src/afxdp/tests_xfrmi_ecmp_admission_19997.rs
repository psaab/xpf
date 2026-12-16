//! #19997: multi-tunnel xfrmi ECMP admission recheck must validate the winning
//! MAIN route's entire drivable lladdrless egress set instead of re-resolving
//! with a per-destination hash and dropping flows whose per-flow hash picked
//! another xfrmi member, while remaining fail-closed for mixed plaintext ECMP,
//! VRF, and next-table routes.

use super::*;
use crate::afxdp::forwarding::{
    direct_main_table_resolves_lladdrless_egress, lookup_forwarding_resolution_inner_ecmp,
};
use crate::afxdp::tx::dispatch::slow_path_route_identity_requires_drop;

fn make_ecmp_xfrmi_state(member_ifindexes: &[i32], lladdrless_mask: &[bool]) -> ForwardingState {
    let mut state = ForwardingState::default();
    let mut next_hops_v4 = Vec::new();
    let mut next_hops_v6 = Vec::new();
    for (&ifindex, &is_xfrmi) in member_ifindexes.iter().zip(lladdrless_mask.iter()) {
        state.egress.insert(
            ifindex,
            EgressInterface {
                bind_ifindex: ifindex,
                vlan_id: 0,
                mtu: 1400,
                src_mac: [0u8; 6],
                zone_id: 1,
                redundancy_group: 0,
                primary_v4: None,
                primary_v6: None,
            },
        );
        if is_xfrmi {
            state.lladdrless_egress.insert(ifindex);
        }
        next_hops_v4.push(RouteNextHopV4 {
            ifindex,
            logical_interface_id: ifindex as u64,
            tunnel_endpoint_id: 0,
            next_hop: None,
            weight: 1,
            link_down: false,
        });
        next_hops_v6.push(RouteNextHopV6 {
            ifindex,
            logical_interface_id: ifindex as u64,
            tunnel_endpoint_id: 0,
            next_hop: None,
            weight: 1,
            link_down: false,
        });
    }
    state.routes_v4.insert(
        "inet.0".to_string(),
        vec![RouteEntryV4 {
            prefix: PrefixV4::from_net("10.200.0.0/16".parse().unwrap()),
            preference: 5,
            mtu: 0,
            discard: false,
            reject: false,
            next_table: String::new(),
            next_hops: next_hops_v4,
            rule_priority: 0,
            flags: 0,
        }],
    );
    state.routes_v6.insert(
        "inet6.0".to_string(),
        vec![RouteEntryV6 {
            prefix: PrefixV6::from_net("2001:db8:200::/48".parse().unwrap()),
            preference: 5,
            mtu: 0,
            discard: false,
            reject: false,
            next_table: String::new(),
            next_hops: next_hops_v6,
            rule_priority: 0,
            flags: 0,
        }],
    );
    state
}

#[test]
fn multi_xfrmi_ecmp_admits_all_members_across_flow_hashes_19997() {
    let state = make_ecmp_xfrmi_state(&[501, 502, 503], &[true, true, true]);
    let dst_v4 = IpAddr::V4(Ipv4Addr::new(10, 200, 1, 9));
    let dst_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x200, 0, 0, 0, 0, 9));

    for dst in [dst_v4, dst_v6] {
        let mut seen_members = std::collections::BTreeSet::new();
        for flow_hash in 1..=64u64 {
            let res = lookup_forwarding_resolution_inner_ecmp(
                &state,
                None,
                dst,
                None,
                Some(flow_hash),
            )
            .resolution;
            assert_eq!(res.disposition, ForwardingDisposition::MissingNeighbor);
            seen_members.insert(res.egress_ifindex);

            let decision = SessionDecision {
                resolution: res,
                nat: NatDecision::default(),
                install_table_domain: 0,
                install_table_check: 0,
            };
            assert!(
                direct_main_table_resolves_lladdrless_egress(&state, dst, res.egress_ifindex),
                "every xfrmi ECMP member {} must pass direct MAIN recheck for {dst}",
                res.egress_ifindex
            );
            assert!(
                !slow_path_route_identity_requires_drop(decision, &state, Some(dst)),
                "permitted xfrmi ECMP flow must NOT drop as slow_path_ingress_identity_lost"
            );
        }
        assert_eq!(
            seen_members.len(),
            3,
            "fixture must exercise all 3 ECMP xfrmi members for {dst}"
        );
    }
}

#[test]
fn mixed_xfrmi_and_plaintext_ecmp_fails_closed_19997() {
    // Member 501 is xfrmi, member 502 is a plaintext NIC (not lladdrless).
    let state = make_ecmp_xfrmi_state(&[501, 502], &[true, false]);
    let dst = IpAddr::V4(Ipv4Addr::new(10, 200, 1, 9));
    assert!(
        !direct_main_table_resolves_lladdrless_egress(&state, dst, 501),
        "mixed xfrmi + plaintext ECMP must fail closed so kernel cannot leak plaintext"
    );
}

#[test]
fn non_main_vrf_xfrmi_still_fails_closed_19997() {
    let mut state = make_ecmp_xfrmi_state(&[501, 502], &[true, true]);
    state.ifindex_to_routing_domain.insert(502, 7);
    let dst = IpAddr::V4(Ipv4Addr::new(10, 200, 1, 9));
    assert!(
        !direct_main_table_resolves_lladdrless_egress(&state, dst, 501),
        "ECMP set containing a non-MAIN VRF xfrmi must fail closed"
    );
    assert!(
        !direct_main_table_resolves_lladdrless_egress(&state, dst, 502),
        "non-MAIN VRF xfrmi must fail closed"
    );
}
