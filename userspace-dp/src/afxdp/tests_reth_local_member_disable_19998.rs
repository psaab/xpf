//! #19998: disabling only the local physical member of a peer-owned RETH must
//! preserve both bare-gateway default coverage (`connected_*_peer_owned`) and
//! peer-owned connected subnet forwarding (`connected_*` -> HAInactive ->
//! FabricRedirect) while keeping local RX and local delivery strictly fenced.

use super::test_fixtures::{nat_snapshot_with_fabric, v5};
use super::tests_split_rg_failback_18531::rg;
use super::*;
use crate::afxdp::forwarding::{
    enforce_ha_resolution_snapshot, lookup_forwarding_resolution_inner,
};
use crate::{InterfaceAddressSnapshot, InterfaceSnapshot, RouteSnapshot};

const PEER_RETH_IF: i32 = 25;

#[test]
fn peer_owned_local_member_disabled_reth_preserves_bare_gateway_and_connected_prefix_19998() {
    let mut snap = nat_snapshot_with_fabric();
    // Replace / add peer-owned RETH1 unit whose local member is disabled
    // (`admin_disabled: true`, `connected_rg_peer_owned: true`, `redundancy_group: 1`)
    // carrying its configured subnet `198.51.100.2/24`.
    snap.interfaces.push(InterfaceSnapshot {
        name: "reth1.0".into(),
        is_unit: Some(true),
        zone: "wan".into(),
        linux_name: "ge-0-0-1".into(),
        ifindex: PEER_RETH_IF,
        mtu: 1500,
        admin_disabled: true,
        redundancy_group: 1,
        connected_rg_peer_owned: true,
        hardware_addr: "02:bf:72:01:00:01".into(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "198.51.100.2/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    // Bare-gateway default route (unqualified — no `@reth1.0`) whose gateway sits
    // inside the peer-owned RETH subnet `198.51.100.0/24`.
    snap.routes.retain(|r| r.destination != "0.0.0.0/0");
    snap.routes.push(RouteSnapshot {
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "0.0.0.0/0".into(),
        preference: 5,
        next_hops: vec!["198.51.100.1".into()],
        next_hop_weights: vec![1],
        ..Default::default()
    });

    let state = build_forwarding_state(&v5(snap));
    let mut ha = BTreeMap::new();
    ha.insert(1, rg(false, 100)); // RG1 is standby / peer-owned here
    ha.insert(2, rg(true, 100)); // RG2 is active here

    // 1. Bare-gateway default destination 1.1.1.1 must bind to PEER_RETH_IF
    //    and HA-demote to HAInactive (driving FabricRedirect), NOT DiscardRoute.
    let raw_default = lookup_forwarding_resolution_inner(
        &state,
        None,
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        None,
    )
    .resolution;
    assert_eq!(
        raw_default.egress_ifindex, PEER_RETH_IF,
        "bare gateway 198.51.100.1 must bind to peer-owned locally-disabled RETH"
    );
    let gated_default = enforce_ha_resolution_snapshot(&state, &ha, 100, raw_default);
    assert_eq!(
        gated_default.disposition,
        ForwardingDisposition::HAInactive,
        "bare-gateway default must HA-demote to HAInactive for FabricRedirect (#19998)"
    );

    // 2. Destination inside peer-owned connected subnet 198.51.100.50 must
    //    resolve Connected on PEER_RETH_IF -> HAInactive (FabricRedirect).
    let raw_conn = lookup_forwarding_resolution_inner(
        &state,
        None,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
        None,
    )
    .resolution;
    assert_eq!(raw_conn.egress_ifindex, PEER_RETH_IF);
    let gated_conn = enforce_ha_resolution_snapshot(&state, &ha, 100, raw_conn);
    assert_eq!(
        gated_conn.disposition,
        ForwardingDisposition::HAInactive,
        "peer-owned connected destination must HA-demote to HAInactive for FabricRedirect (#19998)"
    );

    // 3. Local delivery to the disabled member's IP and local RX on PEER_RETH_IF
    //    must remain strictly fenced.
    assert!(
        !state
            .local_v4
            .contains(&Ipv4Addr::new(198, 51, 100, 2)),
        "disabled local RETH member must NOT register local_v4 delivery"
    );
    assert!(
        !state.ifindex_to_zone_id.contains_key(&PEER_RETH_IF),
        "disabled local RETH member must remain fenced out of local RX zone identity"
    );
}
