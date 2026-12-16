use super::forwarding::{zone_host_inbound_from_tokens, zone_host_inbound_from_tokens_with_pcp_port};
use super::*;

/// #20011 fail-on-revert: `system-services pcp` must admit UDP/5351 (dual-family)
/// and deny adjacent ports and TCP/5351; `system-services all` must keep Junos
/// scoping and NOT admit UDP/5351; `any-service` still admits it.
#[test]
fn host_inbound_pcp_service_admits_udp_5351_and_stays_out_of_all_20011() {
    let all_hi = zone_host_inbound_from_tokens(&["all".to_string()], &[]);
    assert!(
        !all_hi.admits(PROTO_UDP, 5351, false, 0),
        "system-services all must NOT admit UDP/5351 IPv4 (#20011)"
    );
    assert!(
        !all_hi.admits(PROTO_UDP, 5351, true, 0),
        "system-services all must NOT admit UDP/5351 IPv6 (#20011)"
    );

    let pcp_hi = zone_host_inbound_from_tokens(&["pcp".to_string()], &[]);
    assert!(
        pcp_hi.admits(PROTO_UDP, 5351, false, 0),
        "system-services pcp must admit UDP/5351 IPv4 (#20011)"
    );
    assert!(
        pcp_hi.admits(PROTO_UDP, 5351, true, 0),
        "system-services pcp must admit UDP/5351 IPv6 (#20011)"
    );
    assert!(
        !pcp_hi.admits(PROTO_UDP, 5352, false, 0),
        "system-services pcp must deny adjacent UDP/5352"
    );
    assert!(
        !pcp_hi.admits(PROTO_TCP, 5351, false, 0),
        "system-services pcp must deny TCP/5351"
    );

    let custom_hi = zone_host_inbound_from_tokens_with_pcp_port(&["pcp".to_string()], &[], &[], 5555);
    assert!(
        custom_hi.admits(PROTO_UDP, 5555, false, 0),
        "custom PCP listen port 5555 must be admitted"
    );
    assert!(
        !custom_hi.admits(PROTO_UDP, 5351, false, 0),
        "default port 5351 must stay closed when PCP listen port is overridden to 5555"
    );

    let any_hi = zone_host_inbound_from_tokens(&["any-service".to_string()], &[]);
    assert!(
        any_hi.admits(PROTO_UDP, 5351, false, 0),
        "any-service must still admit UDP/5351"
    );
}

/// #20011: ConfigSnapshot.pcp_listen_port must wire end-to-end into BOTH
/// `zone_host_inbound` (`populate_zones`) and per-interface overrides
/// `ifindex_host_inbound` (`populate_interfaces`), admitting the custom PCP
/// listen port while keeping UDP/5351 closed.
#[test]
fn snapshot_custom_pcp_listen_port_wires_zone_and_iface_host_inbound_20011() {
    let snap = ConfigSnapshot {
        pcp_listen_port: 5555,
        zones: vec![ZoneSnapshot {
            name: "trust".into(),
            id: 10,
            host_inbound_configured: true,
            host_inbound_system_services: vec!["pcp".into()],
            ..Default::default()
        }],
        interfaces: vec![InterfaceSnapshot {
            name: "ge-0/0/1.0".into(),
            is_unit: Some(true),
            zone: "trust".into(),
            egress_zone: "trust".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 42,
            mtu: 1500,
            host_inbound_configured: true,
            host_inbound_system_services: vec!["pcp".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_forwarding_state(&snap);

    let zone_hi = state
        .zone_host_inbound
        .get(&10)
        .expect("zone host-inbound must be built");
    assert!(
        zone_hi.admits(PROTO_UDP, 5555, false, 0),
        "zone host-inbound must admit custom PCP port 5555"
    );
    assert!(
        !zone_hi.admits(PROTO_UDP, 5351, false, 0),
        "zone host-inbound must close default port 5351 when custom PCP port 5555 is set"
    );

    let iface_hi = state
        .ifindex_host_inbound
        .get(&42)
        .expect("per-interface host-inbound override must be built");
    assert!(
        iface_hi.admits(PROTO_UDP, 5555, false, 0),
        "per-interface host-inbound override must admit custom PCP port 5555"
    );
    assert!(
        !iface_hi.admits(PROTO_UDP, 5351, false, 0),
        "per-interface host-inbound override must close default port 5351 when custom PCP port 5555 is set"
    );
}
