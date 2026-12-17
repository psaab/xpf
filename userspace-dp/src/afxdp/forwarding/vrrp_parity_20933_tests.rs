use super::*;
use crate::afxdp::types::{EgressInterface, ForwardingState, VrrpVmacSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn vrrp_vmac_bitset_and_dst_mac_accepted_20933() {
    let mut state = ForwardingState::default();
    let if_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    state.egress.insert(
        10,
        EgressInterface {
            bind_ifindex: 10,
            vlan_id: 0,
            mtu: 1500,
            src_mac: if_mac,
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 61, 2)),
            primary_v6: None,
        },
    );
    state.egress.insert(
        20,
        EgressInterface {
            bind_ifindex: 10,
            vlan_id: 200,
            mtu: 1500,
            src_mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 62, 2)),
            primary_v6: None,
        },
    );
    state.ingress_logical_ifindex.insert((10, 200), 20);

    let mut vmacs = VrrpVmacSet::default();
    assert!(vmacs.insert_mac([0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a]));
    assert!(vmacs.insert_mac([0x00, 0x00, 0x5e, 0x00, 0x02, 0x0a]));
    assert!(!vmacs.insert_mac([0x00, 0x00, 0x5e, 0x00, 0x01, 0x00])); // VRID 0 invalid
    assert!(!vmacs.insert_mac([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])); // non-VRRP MAC
    state.parity.vrrp_vmacs_by_ifindex.insert(10, vmacs);

    let mut frame_own = [0u8; 64];
    frame_own[..6].copy_from_slice(&if_mac);
    assert!(ingress_destination_mac_accepted(&state, 10, 0, &frame_own));

    let mut frame_v4_vmac = [0u8; 64];
    frame_v4_vmac[..6].copy_from_slice(&[0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a]);
    assert!(ingress_destination_mac_accepted(&state, 10, 0, &frame_v4_vmac));

    // Cross-VLAN isolation: VLAN 200 (logical 20 on trunk 10) MUST NOT inherit trunk 10's vMAC!
    assert!(!ingress_destination_mac_accepted(
        &state,
        10,
        200,
        &frame_v4_vmac
    ));

    let mut frame_v6_vmac = [0u8; 64];
    frame_v6_vmac[..6].copy_from_slice(&[0x00, 0x00, 0x5e, 0x00, 0x02, 0x0a]);
    assert!(ingress_destination_mac_accepted(&state, 10, 0, &frame_v6_vmac));

    // Unconfigured VRID 11 must still be dropped.
    let mut frame_other_vrid = [0u8; 64];
    frame_other_vrid[..6].copy_from_slice(&[0x00, 0x00, 0x5e, 0x00, 0x01, 0x0b]);
    assert!(!ingress_destination_mac_accepted(&state, 10, 0, &frame_other_vrid));

    // Unrelated unicast MAC must still be dropped.
    let mut frame_foreign = [0u8; 64];
    frame_foreign[..6].copy_from_slice(&[0x02, 0x99, 0x88, 0x77, 0x66, 0x55]);
    assert!(!ingress_destination_mac_accepted(&state, 10, 0, &frame_foreign));
}

#[test]
fn vrrp_no_accept_data_drops_host_inbound_scoped_by_vrf_20933() {
    let mut state = ForwardingState::default();
    state.has_routing_domains = true;
    state.ifindex_to_routing_domain.insert(10, 1); // VRF-A
    state.ifindex_to_routing_domain.insert(20, 2); // VRF-B

    let vip4 = Ipv4Addr::new(10, 0, 61, 1);
    let vip6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let vll6: Ipv6Addr = "fe80::200:5eff:fe00:20a".parse().unwrap();
    state.parity.vrrp_no_accept_v4.insert((1, vip4));
    state.parity.vrrp_no_accept_v6.insert((1, vip6));
    state.parity.vrrp_no_accept_v6.insert((1, vll6));

    // In VRF-A (ifindex 10, rd 1): ICMP echo, TCP/22, and ICMPv6 echo to VIP & vLL are dropped.
    assert!(!host_inbound_admits_iface_for_destination(
        &state,
        10,
        1,
        1, // ICMP
        0,
        false,
        8, // Echo Request
        IpAddr::V4(vip4),
    ));
    assert!(!host_inbound_admits_iface_for_destination(
        &state,
        10,
        1,
        6, // TCP
        22,
        false,
        0,
        IpAddr::V4(vip4),
    ));
    assert!(!host_inbound_admits_iface_for_destination(
        &state,
        10,
        1,
        58, // ICMPv6
        0,
        true,
        128, // Echo Request
        IpAddr::V6(vip6),
    ));
    assert!(!host_inbound_admits_iface_for_destination(
        &state,
        10,
        1,
        58,
        0,
        true,
        128,
        IpAddr::V6(vll6),
    ));

    // Cross-VRF isolation: VRF-B (ifindex 20, rd 2) MUST NOT be poisoned by VRF-A's no-accept-data VIP!
    assert!(host_inbound_admits_iface_for_destination(
        &state,
        20,
        1,
        1,
        0,
        false,
        8,
        IpAddr::V4(vip4),
    ));
    assert!(host_inbound_admits_iface_for_destination(
        &state,
        20,
        1,
        58,
        0,
        true,
        128,
        IpAddr::V6(vip6),
    ));

    // VRRP (proto 112) and IPv6 Neighbor Discovery (types 133..=136) stay admitted in VRF-A.
    assert!(host_inbound_admits_iface_for_destination(
        &state,
        10,
        1,
        112,
        0,
        false,
        0,
        IpAddr::V4(vip4),
    ));
    assert!(host_inbound_admits_iface_for_destination(
        &state,
        10,
        1,
        58,
        0,
        true,
        135, // Neighbor Solicitation
        IpAddr::V6(vll6),
    ));
    // Non-VIP local IP in VRF-A is unaffected.
    assert!(host_inbound_admits_iface_for_destination(
        &state,
        10,
        1,
        1,
        0,
        false,
        8,
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 2)),
    ));
}
