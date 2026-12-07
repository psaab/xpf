//! #10312: a routing-instance member interface resolves in its instance table,
//! not MAIN, even when no PBR term steers the packet.
//!
//! Pre-fix `ingress_route_table_override` returned `RouteOverride::None` for
//! every non-PBR packet, so the miss path resolved the destination in the
//! global `inet.0`/`inet6.0` — a WAN leak for RI members. Post-fix the two
//! `None` sites fall back to the native instance table synthesized from the
//! flow's routing domain (stage-9b-stamped, fabric-aware) or, when the domain
//! is unstamped (flowless L3-only contexts) or the instance has no dataplane
//! presence yet, from the ingress interface's instance name.
//!
//! Fixture: `tenant-a` owns ge-0/0/1.80 (101, 10.0.0.1/24, RG 1) with a
//! production-faithful shipped domain id; MAIN owns ge-wan (13,
//! 203.0.113.1/30, RG 1) plus a 0/0 default route, and ge-lan (24,
//! 192.168.1.1/24) for the default-instance control. Membership is shipped
//! BOTH ways Go ships it (name + domain); the gate control (F6) pins that
//! name-only membership does NOT activate native synthesis.

use super::super::forwarding_build::*;
use super::*;
use crate::ip_proto::PROTO_TCP;
use crate::session::install_table_identity;
use crate::test_zone_ids::*;
use crate::{
    ConfigSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceAddressSnapshot,
    InterfaceSnapshot, NeighborSnapshot, RouteSnapshot, ZoneSnapshot,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

const TENANT_IFINDEX: i32 = 101;
const WAN_IFINDEX: i32 = 13;
const LAN_IFINDEX: i32 = 24;
const RG1: i32 = 1;

fn tenant_domain() -> u32 {
    install_table_identity("tenant-a").0
}

fn base_snapshot() -> ConfigSnapshot {
    ConfigSnapshot {
        zones: vec![
            ZoneSnapshot {
                name: "za".to_string(),
                id: TEST_TRUST_ZONE_ID,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "wan".to_string(),
                id: TEST_UNTRUST_ZONE_ID,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "lan".to_string(),
                id: TEST_LAN_ZONE_ID,
                ..Default::default()
            },
        ],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/1.80".to_string(),
                zone: "za".to_string(),
                routing_instance: "tenant-a".to_string(),
                routing_domain: tenant_domain(),
                linux_name: "ge-0-0-1.80".to_string(),
                ifindex: TENANT_IFINDEX,
                hardware_addr: "02:00:00:00:00:a1".to_string(),
                addresses: vec![
                    InterfaceAddressSnapshot {
                        family: "inet".to_string(),
                        address: "10.0.0.1/24".to_string(),
                        scope: 0,
                    ..Default::default()
                },
                    InterfaceAddressSnapshot {
                        family: "inet6".to_string(),
                        address: "2001:db8:a::1/64".to_string(),
                        scope: 0,
                    ..Default::default()
                },
                ],
                redundancy_group: RG1,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-wan".to_string(),
                zone: "wan".to_string(),
                linux_name: "ge-wan".to_string(),
                ifindex: WAN_IFINDEX,
                hardware_addr: "02:00:00:00:00:0d".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "203.0.113.1/30".to_string(),
                    scope: 0,
                ..Default::default()
            }],
                redundancy_group: RG1,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-lan".to_string(),
                zone: "lan".to_string(),
                linux_name: "ge-lan".to_string(),
                ifindex: LAN_IFINDEX,
                hardware_addr: "02:00:00:00:00:18".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "192.168.1.1/24".to_string(),
                    scope: 0,
                ..Default::default()
            }],
                ..Default::default()
            },
        ],
        routes: vec![RouteSnapshot {
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "0.0.0.0/0".to_string(),
            next_hops: vec!["203.0.113.2".to_string()],
            mtu: 0,
            ..Default::default()
        }],
        neighbors: vec![NeighborSnapshot {
            interface: "ge-wan".to_string(),
            ifindex: WAN_IFINDEX,
            family: "inet".to_string(),
            ip: "203.0.113.2".to_string(),
            mac: "00:aa:bb:cc:dd:0d".to_string(),
            state: "reachable".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// F1 fixture helper: attach a v4 PBR filter to the tenant member whose single
/// steering term matches `steer_dst` into `target_instance`.
fn pbr_snapshot_for(steer_dst: &str, target_instance: &str) -> ConfigSnapshot {
    let mut snapshot = base_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "pbr4".to_string(),
        family: "inet".to_string(),
        terms: vec![
            FirewallTermSnapshot {
                name: "steer".to_string(),
                destination_addresses: vec![steer_dst.to_string()],
                routing_instance: target_instance.to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "default".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == TENANT_IFINDEX)
        .expect("tenant member must exist")
        .filter_input_v4 = "pbr4".to_string();
    snapshot
}

fn v4_flow(src: Ipv4Addr, dst: Ipv4Addr, domain: u32) -> SessionFlow {
    SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            src_port: 55068,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: domain,
        },
    }
}

fn v4_meta(ingress_ifindex: i32) -> UserspaceDpMeta {
    UserspaceDpMeta {
        ingress_ifindex: ingress_ifindex as u32,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        ..Default::default()
    }
}

fn v6_flow(src: Ipv6Addr, dst: Ipv6Addr, domain: u32) -> SessionFlow {
    SessionFlow {
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst),
        forward_key: SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6(src),
            dst_ip: IpAddr::V6(dst),
            src_port: 55068,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: domain,
        },
    }
}

fn v6_meta(ingress_ifindex: i32) -> UserspaceDpMeta {
    UserspaceDpMeta {
        ingress_ifindex: ingress_ifindex as u32,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        ..Default::default()
    }
}

/// F1: an RI-member ingress with NO input filter resolves in its instance
/// table, not MAIN. RED pre-fix (`None` → MAIN/WAN); GREEN post-fix.
#[test]
fn ri_member_without_pbr_steers_into_instance_table_10312() {
    let state = build_forwarding_state(&base_snapshot());
    assert!(
        state.has_routing_domains,
        "FIXTURE: the membership gate must be armed or this cell is vacuous"
    );
    let flow = v4_flow(
        Ipv4Addr::new(10, 0, 0, 42),
        Ipv4Addr::new(8, 8, 8, 8),
        tenant_domain(),
    );
    let meta = v4_meta(TENANT_IFINDEX);
    let RouteOverride::Table {
        table,
        domain,
        check,
    } = ingress_route_table_override(&state, &[], meta, &flow, None, None, 0, None)
    else {
        panic!("an RI-member packet with no PBR filter must steer into tenant-a.inet.0, not MAIN");
    };
    assert_eq!(table, "tenant-a.inet.0");
    assert_eq!((domain, check), install_table_identity("tenant-a"));
}

/// F2 (v6 twin): the formed table carries the packet family's suffix.
#[test]
fn ri_member_without_pbr_forms_v6_instance_table_10312() {
    let state = build_forwarding_state(&base_snapshot());
    let flow = v6_flow(
        "2001:db8:a::42".parse().unwrap(),
        "2001:db8::1".parse().unwrap(),
        tenant_domain(),
    );
    let meta = v6_meta(TENANT_IFINDEX);
    let RouteOverride::Table {
        table,
        domain,
        check,
    } = ingress_route_table_override(&state, &[], meta, &flow, None, None, 0, None)
    else {
        panic!("an RI-member v6 packet with no PBR filter must steer into tenant-a.inet6.0");
    };
    assert_eq!(table, "tenant-a.inet6.0");
    assert_eq!((domain, check), install_table_identity("tenant-a"));
}

/// F3: a filter that does NOT match still falls back to the native table
/// (the second `None` site). RED pre-fix; GREEN post-fix.
#[test]
fn ri_member_with_nonmatching_filter_falls_back_to_instance_10312() {
    let state = build_forwarding_state(&pbr_snapshot_for("8.8.8.8/32", "blue"));
    let flow = v4_flow(
        Ipv4Addr::new(10, 0, 0, 42),
        Ipv4Addr::new(1, 1, 1, 1),
        tenant_domain(),
    );
    let meta = v4_meta(TENANT_IFINDEX);
    let RouteOverride::Table { table, .. } =
        ingress_route_table_override(&state, &[], meta, &flow, None, None, 0, None)
    else {
        panic!("a non-matching PBR filter must fall back to tenant-a.inet.0, not MAIN");
    };
    assert_eq!(table, "tenant-a.inet.0");
}

/// F4 (control): a MATCHING PBR term still wins over the native table.
/// GREEN pre- and post-fix — precedence is unchanged.
#[test]
fn matching_pbr_term_still_wins_over_native_table_10312() {
    let state = build_forwarding_state(&pbr_snapshot_for("8.8.8.8/32", "blue"));
    let flow = v4_flow(
        Ipv4Addr::new(10, 0, 0, 42),
        Ipv4Addr::new(8, 8, 8, 8),
        tenant_domain(),
    );
    let meta = v4_meta(TENANT_IFINDEX);
    let RouteOverride::Table {
        table,
        domain,
        check,
    } = ingress_route_table_override(&state, &[], meta, &flow, None, None, 0, None)
    else {
        panic!("CONTROL: a matching PBR term must steer");
    };
    assert_eq!(table, "blue.inet.0");
    assert_eq!((domain, check), install_table_identity("blue"));
}

/// F5 (control): a default-instance ingress still resolves MAIN.
/// GREEN pre- and post-fix.
#[test]
fn default_ingress_still_resolves_main_10312() {
    let state = build_forwarding_state(&base_snapshot());
    let flow = v4_flow(Ipv4Addr::new(192, 168, 1, 50), Ipv4Addr::new(8, 8, 8, 8), 0);
    let meta = v4_meta(LAN_IFINDEX);
    assert!(
        matches!(
            ingress_route_table_override(&state, &[], meta, &flow, None, None, 0, None),
            RouteOverride::None
        ),
        "CONTROL: a default-instance packet must keep resolving MAIN"
    );
}

/// F6 (control): name-only membership (domain unshipped, gate off) does NOT
/// activate native synthesis — the #7160 single-bool gate still guards it.
/// GREEN pre- and post-fix.
#[test]
fn name_only_membership_does_not_activate_native_table_10312() {
    let mut snapshot = base_snapshot();
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == TENANT_IFINDEX)
        .expect("tenant member must exist")
        .routing_domain = 0;
    let state = build_forwarding_state(&snapshot);
    assert!(
        !state.has_routing_domains,
        "FIXTURE: stripping the shipped domain must disarm the gate"
    );
    let flow = v4_flow(Ipv4Addr::new(10, 0, 0, 42), Ipv4Addr::new(8, 8, 8, 8), 0);
    let meta = v4_meta(TENANT_IFINDEX);
    assert!(
        matches!(
            ingress_route_table_override(&state, &[], meta, &flow, None, None, 0, None),
            RouteOverride::None
        ),
        "CONTROL: with the membership gate off the override must stay None"
    );
}

/// F7: end-to-end at the forwarding boundary — the steered table resolves a
/// tenant-connected destination to the member interface, not the WAN.
/// RED pre-fix (egress 13 via MAIN 0/0); GREEN post-fix (egress 101).
#[test]
fn native_table_lookup_egresses_member_not_wan_10312() {
    let state = build_forwarding_state(&base_snapshot());
    let flow = v4_flow(
        Ipv4Addr::new(10, 0, 0, 42),
        Ipv4Addr::new(10, 0, 0, 99),
        tenant_domain(),
    );
    let meta = v4_meta(TENANT_IFINDEX);
    // Mirror the miss path: the override (if any) selects the lookup table.
    let table = match ingress_route_table_override(&state, &[], meta, &flow, None, None, 0, None) {
        RouteOverride::Table { table, .. } => Some(table),
        RouteOverride::None => None,
        RouteOverride::Drop => panic!("no filter is configured; Drop is unreachable"),
    };
    let resolved = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &Arc::new(ShardedNeighborMap::new()),
        flow.dst_ip,
        table.as_deref(),
    )
    .resolution;
    assert_eq!(
        resolved.egress_ifindex, TENANT_IFINDEX,
        "a tenant-connected destination must egress the member interface, not the WAN"
    );
}

/// F8: flowless-shaped input (unstamped domain, L3-only context) still
/// synthesizes the native table from the ingress name. RED pre-fix.
#[test]
fn unstamped_flowless_context_falls_back_to_ingress_name_10312() {
    let state = build_forwarding_state(&base_snapshot());
    // A flowless L3-only context carries no staged domain (domain 0).
    let flow = v4_flow(Ipv4Addr::new(10, 0, 0, 42), Ipv4Addr::new(10, 0, 0, 99), 0);
    let meta = v4_meta(TENANT_IFINDEX);
    let RouteOverride::Table { table, .. } =
        ingress_route_table_override(&state, &[], meta, &flow, None, None, 0, None)
    else {
        panic!("an unstamped RI-member context must still synthesize tenant-a.inet.0");
    };
    assert_eq!(table, "tenant-a.inet.0");
}

/// F10: a nonzero domain with no current family/owner row is terminal, never
/// an implicit MAIN lookup. RED-on-revert: mapping this state to
/// `RouteOverride::None` sends the packet to the WAN default route.
#[test]
fn unresolvable_native_domain_does_not_fall_back_to_main_10312() {
    let mut state = build_forwarding_state(&base_snapshot());
    state
        .install_tables
        .get_mut(&tenant_domain())
        .expect("tenant registry row")
        .v4 = None;
    let flow = v4_flow(
        Ipv4Addr::new(10, 0, 0, 42),
        Ipv4Addr::new(8, 8, 8, 8),
        tenant_domain(),
    );
    let meta = v4_meta(TENANT_IFINDEX);
    assert!(
        matches!(
            ingress_route_table_override(&state, &[], meta, &flow, None, None, 0, None),
            RouteOverride::Drop
        ),
        "a nonzero domain with no v4 owner must terminate, not resolve in MAIN/WAN"
    );
}

/// An encoded fabric zone whose members span routing instances is not a MAIN
/// table identity. The main table has a default route here, and the destination
/// is tenant-a-only; falling back to MAIN would therefore select the WAN.
/// RED-on-revert: making a missing zone-domain lookup resolve to 0 yields
/// `RouteOverride::None` instead of this cell's terminal Drop.
#[test]
fn ambiguous_fabric_zone_does_not_fall_back_to_main_11061() {
    const FABRIC_IFINDEX: i32 = 21;
    let mut snapshot = base_snapshot();
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/2.0".to_string(),
        zone: "za".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: 102,
        hardware_addr: "02:00:00:00:00:a2".to_string(),
        ..Default::default()
    });
    let state = build_forwarding_state(&snapshot);
    assert!(
        state.has_routing_domains,
        "FIXTURE: routing domains must be enabled"
    );
    assert!(
        !state.zone_routing_domain.contains_key(&TEST_TRUST_ZONE_ID),
        "FIXTURE: zone za must span tenant-a and the default instance"
    );

    assert_eq!(
        state.zone_routing_domain.get(&TEST_LAN_ZONE_ID).copied(),
        Some(0),
        "FIXTURE: an unambiguous default-instance zone must retain domain 0"
    );
    assert_eq!(
        crate::afxdp::forwarding::ingress_routing_domain(
            &state,
            FABRIC_IFINDEX,
            0,
            Some(TEST_LAN_ZONE_ID),
        ),
        0,
        "an unambiguous default zone must still resolve to MAIN"
    );

    let domain = crate::afxdp::forwarding::ingress_routing_domain(
        &state,
        FABRIC_IFINDEX,
        0,
        Some(TEST_TRUST_ZONE_ID),
    );
    let flow = v4_flow(
        Ipv4Addr::new(10, 0, 0, 42),
        Ipv4Addr::new(10, 0, 0, 99),
        domain,
    );
    let main = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &Arc::new(ShardedNeighborMap::new()),
        flow.dst_ip,
        None,
    )
    .resolution;
    assert_eq!(
        main.egress_ifindex, WAN_IFINDEX,
        "FIXTURE: an accidental MAIN lookup must select the configured WAN default"
    );
    assert!(
        matches!(
            ingress_route_table_override(
                &state,
                &[],
                v4_meta(FABRIC_IFINDEX),
                &flow,
                Some(TEST_TRUST_ZONE_ID),
                None,
                0,
                None,
            ),
            RouteOverride::Drop
        ),
        "an ambiguous fabric zone must not allow an RI-only destination to \
         use the MAIN default route"
    );
    assert_ne!(
        domain, 0,
        "an ambiguous zone must not alias the MAIN session domain"
    );
    assert!(
        !state.install_tables.contains_key(&domain),
        "FIXTURE: unresolved fabric domain must not select an install table"
    );
}

/// #11061 control: ambiguity quarantines native fallback, not an explicit PBR
/// assignment. A matching policy filter still selects its configured instance.
#[test]
fn explicit_pbr_still_routes_ambiguous_fabric_zone_11061() {
    let mut snapshot = pbr_snapshot_for("10.0.0.99/32", "tenant-a");
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/2.0".to_string(),
        zone: "za".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: 102,
        hardware_addr: "02:00:00:00:00:a2".to_string(),
        ..Default::default()
    });
    let state = build_forwarding_state(&snapshot);
    assert!(
        !state.zone_routing_domain.contains_key(&TEST_TRUST_ZONE_ID),
        "fixture zone must be ambiguous across tenant-a and MAIN"
    );
    let domain = crate::afxdp::forwarding::ingress_routing_domain(
        &state,
        TENANT_IFINDEX,
        0,
        Some(TEST_TRUST_ZONE_ID),
    );
    assert_ne!(domain, 0, "ambiguous zone must keep its synthetic domain");
    let flow = v4_flow(
        Ipv4Addr::new(10, 0, 0, 42),
        Ipv4Addr::new(10, 0, 0, 99),
        domain,
    );
    let RouteOverride::Table {
        table,
        domain: pbr_domain,
        check,
    } = ingress_route_table_override(
        &state,
        &[],
        v4_meta(TENANT_IFINDEX),
        &flow,
        Some(TEST_TRUST_ZONE_ID),
        None,
        0,
        None,
    )
    else {
        panic!("explicit PBR must remain available for an ambiguous fabric zone");
    };
    assert_eq!(table, "tenant-a.inet.0");
    assert_eq!((pbr_domain, check), install_table_identity("tenant-a"));
}

/// #16503: a validated V2 fabric punt carries the peer's logical ingress in
/// `fabric_ingress_ifindex` while `ingress_ifindex` stays the fabric link.
/// The receiver must evaluate that scope's FBF filter (mirroring the CoS
/// re-walk, #14663), so the sender's `then routing-instance blue` steer
/// resolves in the instance table and stamps `install_table_identity`.
/// RED pre-fix: the filter lookup keyed the fabric link (102, no filter) and
/// fell back to the native/main table (`RouteOverride::None`).
#[test]
fn validated_v2_fabric_scope_consults_peer_fbf_filter_16503() {
    const FABRIC_IFINDEX: i32 = 102;
    // PBR filter lives on the tenant member (101); `blue` is the steer target.
    // The diverted route exists only in blue so a wrong-table lookup is
    // observable as a wrong egress, not merely NoRoute.
    let mut snapshot = pbr_snapshot_for("10.0.0.99/32", "blue");
    snapshot.routes.push(crate::RouteSnapshot {
        table: "blue.inet.0".to_string(),
        family: "inet".to_string(),
        destination: "10.0.0.99/32".to_string(),
        next_hops: vec!["10.0.0.99".to_string()],
        ..Default::default()
    });
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/2".to_string(),
        zone: "wan".to_string(),
        routing_instance: "blue".to_string(),
        routing_domain: install_table_identity("blue").0,
        linux_name: "ge-0-0-2".to_string(),
        ifindex: 103,
        hardware_addr: "02:00:00:00:00:a3".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.0.0.1/24".to_string(),
            ..Default::default()
        }],
        redundancy_group: RG1,
        ..Default::default()
    });
    let state = build_forwarding_state(&snapshot);
    let flow = v4_flow(
        Ipv4Addr::new(10, 0, 0, 42),
        Ipv4Addr::new(10, 0, 0, 99),
        0,
    );
    // Fabric-punt meta shape: raw ingress is the fabric link, the validated
    // V2 scope names the peer's tenant ingress carrying the FBF filter.
    let mut fabric_meta = v4_meta(FABRIC_IFINDEX);
    fabric_meta.fabric_ingress_ifindex = TENANT_IFINDEX as u32;
    let RouteOverride::Table {
        table,
        domain,
        check,
    } = ingress_route_table_override(
        &state,
        &[],
        fabric_meta,
        &flow,
        Some(TEST_TRUST_ZONE_ID),
        None,
        0,
        None,
    ) else {
        panic!("#16503: validated V2 fabric scope must consult the peer FBF filter and steer into blue");
    };
    assert_eq!(table, "blue.inet.0");
    assert_eq!((domain, check), install_table_identity("blue"));
    // The stamped table resolves the destination through the blue egress.
    let resolved = lookup_forwarding_resolution_in_table_with_dynamic(
        &state,
        &Arc::new(ShardedNeighborMap::new()),
        flow.dst_ip,
        Some(table.as_str()),
    )
    .resolution;
    assert_eq!(resolved.egress_ifindex, 103, "#16503: instance-table lookup must egress via blue");

    // Local-ingress twin: identical flow arriving directly on the tenant
    // member (no fabric scope) steers the same way — unchanged.
    let RouteOverride::Table {
        table: local_table,
        domain: local_domain,
        check: local_check,
    } = ingress_route_table_override(
        &state,
        &[],
        v4_meta(TENANT_IFINDEX),
        &flow,
        Some(TEST_TRUST_ZONE_ID),
        None,
        0,
        None,
    ) else {
        panic!("local-ingress twin must still steer into blue");
    };
    assert_eq!(local_table, "blue.inet.0");
    assert_eq!((local_domain, local_check), install_table_identity("blue"));
}

/// #16503 control: an ambiguous stamp does NOT populate
/// `fabric_ingress_ifindex` (stage 9 withholds it), so the receiver must not
/// consult the scope's FBF filter. Modelled at the meta contract: fabric raw
/// ingress with the scope field zero must fall back to the native table even
/// though the (withheld) scope interface carries a matching steer.
#[test]
fn ambiguous_fabric_shape_does_not_consult_scope_filter_16503() {
    const FABRIC_IFINDEX: i32 = 102;
    let snapshot = pbr_snapshot_for("10.0.0.99/32", "blue");
    let state = build_forwarding_state(&snapshot);
    let flow = v4_flow(
        Ipv4Addr::new(10, 0, 0, 42),
        Ipv4Addr::new(10, 0, 0, 99),
        0,
    );
    // Ambiguous shape: `fabric_ingress_ifindex == 0` (withheld by stage 9).
    // Without the scope, the fabric link (102, no filter) has no FBF filter,
    // so the outcome is the native fallback for the claimed zone, never the
    // blue steer the withheld scope's filter would have produced.
    let meta = v4_meta(FABRIC_IFINDEX);
    assert_eq!(meta.fabric_ingress_ifindex, 0);
    let outcome = ingress_route_table_override(
        &state,
        &[],
        meta,
        &flow,
        Some(TEST_TRUST_ZONE_ID),
        None,
        0,
        None,
    );
    match outcome {
        RouteOverride::Table { table, domain, check } => {
            assert_ne!(
                (table.as_str(), (domain, check)),
                ("blue.inet.0", install_table_identity("blue")),
                "#16503: ambiguous/withheld scope must not consult the peer FBF filter (blue steer)"
            );
        }
        RouteOverride::None | RouteOverride::Drop => {}
    }
}
