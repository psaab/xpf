//! Fail-on-revert regression tests for the Wave 2 DPI, GeoIP, policy, IPsec-inner,
//! and forwarding-groups lane (#19977, #19978, #19983, #19984, #19985, #19999,
//! #20035, #20047, #20065, #20083, #20084, #20087, #20112, #20164, #20167,
//! #20176, #20177).

use super::dpi_hook::{DpiHookDisposition, inspect_session_packet_dpi};
use super::dpi_stage::{
    apply_non_dynamic_policy_overrides_on_miss, judge_late_resteer_zone_policy,
};
use super::filter::compose_geo_revalidation_gen;
use super::forwarding_groups_stage::{
    ForwardingGroupMissOutcome, ForwardingGroupRewalkOutcome,
    apply_forwarding_groups_on_miss_in_table, rewalk_forwarding_groups_on_dpi_final_in_table,
    rewalk_forwarding_groups_on_member_unusable,
};
use super::*;
use crate::dpi::{DpiCatalog, InlineHostBuf, L7Proto};
use crate::forwarding_groups::elig::{EligBuilder, EligState};
use crate::forwarding_groups::policy::{
    FallbackAction, GroupSpec, MemberSpec, PolicySpec, ProgramSpec, TermSpec,
};
use crate::forwarding_groups::FwdDecision;
use crate::geoip::{GeoTable, GeoTableHandle};
use crate::ip_proto::{PROTO_ICMP, PROTO_TCP};
use crate::policy::{PolicyAction, PolicyCounterStore, parse_policy_state};
use crate::protocol::{
    DpiConfigSnapshot, DpiCustomSignatureSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot,
    ForwardingGroupMemberWire, ForwardingGroupWire, ForwardingGroupsInstallRequest,
    ForwardingPolicyTermWire, ForwardingPolicyWire, GeoIPCountryEntrySnapshot,
    GeoIPTableSnapshot, InterfaceAddressSnapshot, InterfaceSnapshot, NeighborSnapshot,
    PolicyRuleSnapshot, RouteSnapshot, ZoneSnapshot,
};
use crate::session::{SessionDeltaKind, SessionOrigin, SessionTable, TunnelDiscriminator};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

fn build_tls_client_hello_w2(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_ext_len = 2 + 1 + 2 + sni_bytes.len();
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&((1 + 2 + sni_bytes.len()) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01);
    let hl = body.len() as u32;
    hs.extend_from_slice(&[(hl >> 16) as u8, (hl >> 8) as u8, hl as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_tls_server_hello_w2() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x55u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0);
    body.extend_from_slice(&0u16.to_be_bytes());

    let mut hs = Vec::new();
    hs.push(0x02);
    let hl = body.len() as u32;
    hs.extend_from_slice(&[(hl >> 16) as u8, (hl >> 8) as u8, hl as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x03]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_ipv4_tcp_eth_w2(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    payload: &[u8],
) -> (Vec<u8>, UserspaceDpMeta) {
    let ip_total_len = (20 + 20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(14 + ip_total_len as usize);
    pkt.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x01, 0x18]);
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&ip_total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(PROTO_TCP);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.push(0x50);
    pkt.push(tcp_flags);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    let mut meta = UserspaceDpMeta::default();
    meta.addr_family = libc::AF_INET as u8;
    meta.protocol = PROTO_TCP;
    meta.l3_offset = 14;
    meta.l4_offset = 34;
    meta.pkt_len = pkt.len() as u16;
    meta.tcp_flags = tcp_flags;
    (pkt, meta)
}

fn build_ipv4_icmp_echo_eth_w2(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    icmp_type: u8,
    icmp_code: u8,
    ident: u16,
) -> (Vec<u8>, UserspaceDpMeta) {
    let ip_total_len = (20 + 8) as u16;
    let mut pkt = Vec::with_capacity(14 + ip_total_len as usize);
    pkt.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x01, 0x18]);
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&ip_total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(PROTO_ICMP);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    pkt.push(icmp_type);
    pkt.push(icmp_code);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    let mut meta = UserspaceDpMeta::default();
    meta.addr_family = libc::AF_INET as u8;
    meta.protocol = PROTO_ICMP;
    meta.l3_offset = 14;
    meta.l4_offset = 34;
    meta.pkt_len = pkt.len() as u16;
    (pkt, meta)
}

fn mk_basic_meta_w2(in_z: u32, out_z: u32, ingress_ifindex: u32, is_rev: bool) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: in_z,
        egress_zone: out_z,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse: is_rev,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 1,
        inactivity_timeout_ns: None,
        policy_counter_idx: 1,
        policy_counter: None,
        nat_scope_ifindex: None,
    }
}

fn mk_candidate_resolution_w2(ifindex: i32, nh: Ipv4Addr, mac_last: u8) -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: ifindex,
        tx_ifindex: ifindex,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V4(nh)),
        neighbor_mac: Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, mac_last]),
        src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, mac_last]),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 1500,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

fn mk_local_resolution_w2(local_ifindex: i32) -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::LocalDelivery,
        local_ifindex,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

fn mk_tcp_key_w2(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        src_port: sport,
        dst_port: dport,
        discriminator: TunnelDiscriminator::default(),
        routing_domain: 0,
    }
}

/// #20112 (N42-F3): mixed-case `SNI:` and `HOST:` prefixes must compile and
/// enforce identically to lowercase `sni:` and `host:`.
#[test]
fn mixed_case_sni_and_host_prefixes_match_identically_20112() {
    let mut zones = rustc_hash::FxHashMap::default();
    zones.insert("trust".to_string(), 1u32);
    zones.insert("untrust".to_string(), 2u32);

    let rules = vec![
        PolicyRuleSnapshot {
            name: "deny-mixed-sni".to_string(),
            policy_id: 10,
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            dynamic_applications: vec!["SNI:evil.example".to_string()],
            action: "deny".to_string(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "deny-mixed-host".to_string(),
            policy_id: 11,
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            dynamic_applications: vec!["HOST:*.blocked.test".to_string()],
            action: "deny".to_string(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "permit-rest".to_string(),
            policy_id: 12,
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "permit".to_string(),
            ..Default::default()
        },
    ];
    let cat = DpiCatalog::with_defaults(true);
    let mut pol = parse_policy_state("deny", &rules, &zones);
    pol.bind_dpi_catalog(&cat);

    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10));
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let host_evil = InlineHostBuf::from_host_bytes(b"evil.example");
    let m1 = pol
        .evaluate_dynamic_app_rules(
            &cat,
            1,
            2,
            src,
            dst,
            PROTO_TCP,
            40000,
            443,
            None,
            cat.app_id_for_proto(L7Proto::Tls),
            0,
            L7Proto::Tls,
            &host_evil,
            100,
            1_000_000,
            0,
            false,
        )
        .expect("SNI:evil.example must match deny rule");
    assert_eq!(m1.action, PolicyAction::Deny);
    assert_eq!(m1.policy_id, 10);

    let host_sub = InlineHostBuf::from_host_bytes(b"api.blocked.test");
    let m2 = pol
        .evaluate_dynamic_app_rules(
            &cat,
            1,
            2,
            src,
            dst,
            PROTO_TCP,
            40001,
            80,
            None,
            cat.app_id_for_proto(L7Proto::Http),
            0,
            L7Proto::Http,
            &host_sub,
            100,
            1_000_000,
            0,
            false,
        )
        .expect("HOST:*.blocked.test must match deny rule");
    assert_eq!(m2.action, PolicyAction::Deny);
    assert_eq!(m2.policy_id, 11);
}

/// #19999 (N37-F1): stateless IPsec-inner gate MUST fail closed on a dynamic-
/// application rule's provisional `Permit` (`pending_appid == true`).
#[test]
fn ipsec_inner_pending_appid_dynamic_deny_fails_closed_19999() {
    use crate::afxdp::ipsec_inner::{
        IpsecInnerAdvisory, IpsecInnerDecision, IpsecInnerInput, adjudicate_ipsec_inner,
    };
    use crate::afxdp::types::{IpsecTunnelRow, IpsecTunnelRows, PMechInventory, RuntimeView};
    use crate::afxdp::{NeighborEntry, RouteEntryV4, RouteIdentity, ValidationState};
    use crate::prefix::PrefixV4;
    use crate::protocol::{
        IpsecMainRouteNextHopSnapshot, IpsecMainRouteSnapshot, IpsecPMechInventorySnapshot,
        IpsecPMechTunnelRowSnapshot, IpsecTrafficSelectorSnapshot,
    };

    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "vpn".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "trust".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "st0.0".into(),
            zone: "vpn".into(),
            egress_zone: "vpn".into(),
            linux_name: "xfrmi-1".into(),
            ifindex: 10,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/1.0".into(),
            zone: "trust".into(),
            egress_zone: "trust".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 20,
            ..Default::default()
        },
    ];
    snap.policies = vec![PolicyRuleSnapshot {
        name: "dyn-deny-ssh".into(),
        policy_id: 99,
        from_zone: "vpn".into(),
        to_zone: "trust".into(),
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["any".into()],
        dynamic_applications: vec!["junos:SSH".into()],
        action: "deny".into(),
        ..Default::default()
    }];

    let mut forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    forwarding.route_table_identities.insert(
        "inet.0".into(),
        RouteIdentity {
            domain: 0,
            table: 254,
        },
    );
    forwarding.route_table_identities.insert(
        "inet6.0".into(),
        RouteIdentity {
            domain: 0,
            table: 254,
        },
    );
    forwarding.route_table_identity_map_complete = true;
    forwarding.routes_v4.insert(
        "inet.0".into(),
        vec![
            RouteEntryV4::single(
                PrefixV4::from_net("192.0.2.0/24".parse().unwrap()),
                20,
                0,
                Some(Ipv4Addr::new(192, 0, 2, 1)),
                false,
                String::new(),
                0,
            ),
            RouteEntryV4::single(
                PrefixV4::from_net("10.0.0.0/24".parse().unwrap()),
                10,
                0,
                Some(Ipv4Addr::new(10, 0, 0, 2)),
                false,
                String::new(),
                0,
            ),
        ],
    );
    forwarding.neighbors.insert(
        (20, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        NeighborEntry {
            mac: [0x02, 0, 0, 0, 0, 20],
        },
    );
    let rows = IpsecTunnelRows::new([IpsecTunnelRow {
        stn: "st0".into(),
        if_id: 1,
        logical_ifindex: 10,
    }]);
    let inv_snap = IpsecPMechInventorySnapshot {
        policy_identity: "01".repeat(32),
        generation: 77,
        fib_generation: 5,
        complete: true,
        main_routes: vec![
            IpsecMainRouteSnapshot {
                domain: 0,
                table: 254,
                family: "inet".into(),
                destination: "192.0.2.0/24".into(),
                disposition: 1,
                next_hops: vec![IpsecMainRouteNextHopSnapshot {
                    ifindex: 20,
                    weight: 1,
                }],
                ..Default::default()
            },
            IpsecMainRouteSnapshot {
                domain: 0,
                table: 254,
                family: "inet".into(),
                destination: "10.0.0.0/24".into(),
                disposition: 1,
                next_hops: vec![IpsecMainRouteNextHopSnapshot {
                    ifindex: 10,
                    weight: 1,
                }],
                ..Default::default()
            },
        ],
        tunnel_rows: vec![IpsecPMechTunnelRowSnapshot {
            stn: "st0".into(),
            if_id: 1,
            logical_ifindex: 10,
            explicit_selectors: vec![IpsecTrafficSelectorSnapshot {
                name: "selector".into(),
                local_ts: "192.0.2.0/24".into(),
                remote_ts: "10.0.0.0/24".into(),
                source: "named".into(),
            }],
            effective_prefixes: vec!["10.0.0.0/24".into()],
            ingress_prefixes: vec!["10.0.0.0/24".into()],
            destination_prefixes: vec!["192.0.2.0/24".into()],
            inventory_generation: 77,
            fib_generation: 5,
            source_kind: "xfrmi".into(),
            selector_provenance: "named".into(),
            inventory_complete: true,
            inventory_valid: true,
            inventory_reason: String::new(),
        }],
    };
    let view = RuntimeView::new_with_ipsec_authority( // runtime-view-canary: test-local
        ValidationState {
            snapshot_installed: true,
            config_generation: 1,
            fib_generation: 5,
            neighbor_generation: 0,
        },
        Arc::new(forwarding),
        Arc::new(rows),
        1,
        Arc::new(PMechInventory::from_snapshot(Some(&inv_snap))),
        1,
    );

    let (eth, _) = build_ipv4_tcp_eth_w2(
        Ipv4Addr::new(10, 0, 0, 10),
        Ipv4Addr::new(192, 0, 2, 10),
        50000,
        22,
        0x02,
        &[],
    );
    let inner_ip = &eth[14..];
    let decision = adjudicate_ipsec_inner(
        &view,
        IpsecInnerInput {
            slab_id: 0,
            inner_packet: inner_ip,
            stn: "st0",
            inner_family: libc::AF_INET as u8,
            inner_eth_proto: 0x0800,
            protocol: PROTO_TCP,
            rel_l4_offset: 20,
            payload_offset: 20,
            logical_ifindex: 10,
            rx_queue_index: 0,
            advisory: IpsecInnerAdvisory {
                snapshot_generation: 1,
                config_generation: 1,
                fib_generation: 5,
                zone_id: 1,
                if_id: 1,
                pmech_inventory_generation: 77,
                pmech_inventory_fib_generation: 5,
                pmech_policy_identity: [1; 32],
                expected_routing_domain: 0,
                expected_fib_table: 254,
            },
            descriptor: None,
        },
    );
    assert!(
        matches!(
            decision,
            IpsecInnerDecision::Deny {
                stage: "d15_zone_policy_pending_appid",
                policy_id: 99,
                ..
            }
        ),
        "dynamic-app deny rule MUST fail closed on stateless IPsec-inner path, got {decision:?}"
    );
}

/// #20047 (N13-F4): missing GeoIP DB MUST fail closed on Deny/Reject policies
/// and Discard/Reject filter terms so a geo blocklist cannot fall through to
/// a later permit/accept.
#[test]
fn geoip_missing_db_fails_closed_on_deny_and_discard_20047() {
    let mut zones = rustc_hash::FxHashMap::default();
    zones.insert("untrust".to_string(), 1u32);
    zones.insert("trust".to_string(), 2u32);

    let rules = vec![
        PolicyRuleSnapshot {
            name: "deny-ru".into(),
            policy_id: 1,
            from_zone: "untrust".into(),
            to_zone: "trust".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            source_countries: vec!["RU".into()],
            action: "deny".into(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "permit-any".into(),
            policy_id: 2,
            from_zone: "untrust".into(),
            to_zone: "trust".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            action: "permit".into(),
            ..Default::default()
        },
    ];
    let geo_handle = GeoTableHandle::new();
    let mut state = parse_policy_state("deny", &rules, &zones);
    state.set_geo_table(geo_handle.clone());

    let src = IpAddr::V4(Ipv4Addr::new(5, 5, 5, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10));
    let res = crate::policy::evaluate_policy(&state, 1, 2, src, dst, PROTO_TCP, 40000, 443);
    assert_eq!(res, PolicyAction::Deny);

    let filters = vec![FirewallFilterSnapshot {
        name: "geo-block".into(),
        family: "inet".into(),
        terms: vec![
            FirewallTermSnapshot {
                name: "drop-ru".into(),
                source_countries: vec!["RU".into()],
                action: "discard".into(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "accept-rest".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    let fstate = crate::filter::parse_filter_state_with_three_color_preserving_and_geo(
        &filters,
        &[],
        &[],
        &[],
        "",
        "",
        None,
        geo_handle.clone(),
    )
    .expect("compile geo filter");
    let fres = crate::filter::evaluate_filter(
        &fstate,
        "inet:geo-block",
        src,
        dst,
        PROTO_TCP,
        40000,
        443,
        0,
        crate::filter::TermMatchExtra::default(),
    );
    assert_eq!(fres.action, crate::filter::FilterAction::Discard);

    geo_handle.swap(Arc::new(
        GeoTable::try_from_snapshot(&GeoIPTableSnapshot {
            generation: 1,
            country_v4: vec![
                GeoIPCountryEntrySnapshot { prefix: "1.1.1.0/24".into(), country: "US".into() },
                GeoIPCountryEntrySnapshot { prefix: "5.5.5.0/24".into(), country: "RU".into() },
            ],
            ..Default::default()
        })
        .expect("geo table"),
    ));
    assert_eq!(
        crate::policy::evaluate_policy(
            &state,
            1,
            2,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst,
            PROTO_TCP,
            40000,
            443
        ),
        PolicyAction::Permit
    );
    assert_eq!(
        crate::policy::evaluate_policy(&state, 1, 2, src, dst, PROTO_TCP, 40000, 443),
        PolicyAction::Deny
    );
}

/// #20065 (N19-F5) & #20087 (N26a-F1): live GeoIP reload advances filter and
/// zone-policy revalidation generations when GeoIP criteria are configured,
/// leaving non-GeoIP configs untouched.
#[test]
fn geoip_live_reload_advances_filter_and_policy_revalidation_20065_20087() {
    assert_eq!(compose_geo_revalidation_gen(7, 0, false), 7);
    assert_eq!(compose_geo_revalidation_gen(7, 3, false), 7);

    let g0 = compose_geo_revalidation_gen(7, 0, true);
    let g1 = compose_geo_revalidation_gen(7, 1, true);
    let g2 = compose_geo_revalidation_gen(7, 2, true);
    assert_eq!(g0, 7);
    assert_ne!(g1, g0);
    assert_ne!(g2, g1);
    assert_ne!(g1, 0);
    assert_ne!(g2, 0);

    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.zones = vec![
        ZoneSnapshot { name: "untrust".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "trust".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0.0".into(),
            zone: "untrust".into(),
            egress_zone: "untrust".into(),
            linux_name: "ge-0-0-0".into(),
            ifindex: 10,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/1.0".into(),
            zone: "trust".into(),
            egress_zone: "trust".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 20,
            ..Default::default()
        },
    ];
    snap.policies = vec![
        PolicyRuleSnapshot {
            name: "deny-ru".into(),
            policy_id: 1,
            from_zone: "untrust".into(),
            to_zone: "trust".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            source_countries: vec!["RU".into()],
            action: "deny".into(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "permit-all".into(),
            policy_id: 2,
            from_zone: "untrust".into(),
            to_zone: "trust".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            action: "permit".into(),
            ..Default::default()
        },
    ];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    assert!(forwarding.policy.has_geo_rules);
    forwarding.policy.geo_table.swap(Arc::new(
        GeoTable::try_from_snapshot(&GeoIPTableSnapshot {
            generation: 1,
            country_v4: vec![GeoIPCountryEntrySnapshot {
                prefix: "1.1.1.0/24".into(),
                country: "US".into(),
            }],
            ..Default::default()
        })
        .expect("v1"),
    ));

    let src = Ipv4Addr::new(1, 1, 1, 1);
    let dst = Ipv4Addr::new(10, 0, 1, 10);
    let key = mk_tcp_key_w2(src, dst, 40000, 443);
    let decision = SessionDecision {
        resolution: mk_candidate_resolution_w2(20, dst, 0x20),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let meta_s = mk_basic_meta_w2(1, 2, 10, false);
    let mut sessions = SessionTable::new();
    sessions.set_policy_revalidation_phase(compose_geo_revalidation_gen(7, 1, true), false);
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        meta_s.clone(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0x10,
    ));
    sessions.mark_policy_revalidated(
        &key,
        crate::session::PolicyRevalidationKind::LiveEgress,
    );

    forwarding.policy.geo_table.swap(Arc::new(
        GeoTable::try_from_snapshot(&GeoIPTableSnapshot {
            generation: 2,
            country_v4: vec![GeoIPCountryEntrySnapshot {
                prefix: "1.1.1.0/24".into(),
                country: "RU".into(),
            }],
            ..Default::default()
        })
        .expect("v2"),
    ));
    sessions.set_policy_revalidation_phase(compose_geo_revalidation_gen(7, 2, true), false);

    let flow = SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: key.clone(),
    };
    let (_, mut pkt_meta) = build_ipv4_tcp_eth_w2(src, dst, 40000, 443, 0x10, &[]);
    pkt_meta.ingress_ifindex = 10;
    let revoked = policy_revalidation::revalidate_zone_policy_on_session_hit_with_demotion_window(
        &forwarding,
        -1,
        -1,
        &mut sessions,
        &key,
        &meta_s,
        decision,
        Some(&flow),
        pkt_meta,
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        2_000,
        2,
        10,
        0,
        SessionOrigin::ForwardFlow,
        None,
        false,
        None,
    );
    assert!(
        revoked.is_some(),
        "live GeoIP reload moving established source into denied country must revoke"
    );
}

/// #19977 (N09-F2): DPI finalization must NOT run transit late-binding walk on
/// `LocalDelivery` (host-bound) or non-pending typed-ICMP flows even when an
/// unrelated dynamic rule exists under default-deny.
#[test]
fn dpi_finalization_skips_local_delivery_and_preserves_icmp_type_19977() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        max_packets: 1,
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.policies = vec![
        PolicyRuleSnapshot {
            name: "unrelated-dyn-deny".into(),
            policy_id: 50,
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            dynamic_applications: vec!["junos:HTTP".into()],
            action: "deny".into(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "allow-icmp-ping".into(),
            policy_id: 51,
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["junos-icmp-ping".into()],
            action: "permit".into(),
            ..Default::default()
        },
    ];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    let dyn_nb = Arc::new(ShardedNeighborMap::new());
    let ha = BTreeMap::new();
    let mut sessions = SessionTable::new();

    let client = Ipv4Addr::new(10, 0, 1, 10);
    let host_ip = Ipv4Addr::new(10, 0, 1, 1);
    let ssh_key = mk_tcp_key_w2(client, host_ip, 50000, 22);
    let local_decision = SessionDecision {
        resolution: mk_local_resolution_w2(24),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let local_meta = mk_basic_meta_w2(1, 1, 24, false);
    assert!(sessions.install_with_protocol_with_origin(
        ssh_key.clone(),
        local_decision,
        local_meta.clone(),
        SessionOrigin::LocalMiss,
        1_000,
        PROTO_TCP,
        0x18,
    ));
    let (ssh_pkt, ssh_meta) =
        build_ipv4_tcp_eth_w2(client, host_ip, 50000, 22, 0x18, b"SSH-2.0-OpenSSH_9.0\r\n");
    let ssh_flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(host_ip),
        forward_key: ssh_key.clone(),
    };
    let disp_local = inspect_session_packet_dpi(
        &mut sessions,
        None,
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &ssh_key,
        &ssh_flow,
        local_decision,
        &local_meta,
        19977_01,
        &ssh_pkt,
        ssh_meta,
        2_000,
        2,
        false,
    );
    assert!(
        matches!(disp_local, DpiHookDisposition::Continue { .. }),
        "LocalDelivery SSH must not be denied by transit late-binding walk, got {disp_local:?}"
    );

    let wan_ip = Ipv4Addr::new(198, 51, 100, 10);
    let icmp_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(wan_ip),
        src_port: 1234,
        dst_port: 0,
        discriminator: TunnelDiscriminator::default(),
        routing_domain: 0,
    };
    let icmp_decision = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, wan_ip, 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let icmp_meta_s = mk_basic_meta_w2(1, 2, 24, false);
    assert!(sessions.install_with_protocol_with_origin(
        icmp_key.clone(),
        icmp_decision,
        icmp_meta_s.clone(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_ICMP,
        0,
    ));
    let (icmp_pkt, icmp_pkt_meta) = build_ipv4_icmp_echo_eth_w2(client, wan_ip, 8, 0, 1234);
    let icmp_flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(wan_ip),
        forward_key: icmp_key.clone(),
    };
    let disp_icmp = inspect_session_packet_dpi(
        &mut sessions,
        None,
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &icmp_key,
        &icmp_flow,
        icmp_decision,
        &icmp_meta_s,
        19977_02,
        &icmp_pkt,
        icmp_pkt_meta,
        2_000,
        2,
        true,
    );
    assert!(
        matches!(disp_icmp, DpiHookDisposition::Continue { .. }),
        "typed junos-icmp-ping echo (type 8) must match during late binding, got {disp_icmp:?}"
    );
}

/// #19978 (N09-F3): split-RSS reply worker B must adopt forward worker A's
/// finalized SNI verdict from `ShardedSharedSessions` instead of independently
/// judging a hostless ServerHello and tearing down the permitted flow.
fn seed_shared_row_20311(
    shared: &crate::afxdp::shared_ops::ShardedSharedSessions,
    key: SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
    origin: SessionOrigin,
    session_id: u64,
) {
    shared.insert(
        key.clone(),
        SyncedSessionEntry {
            key,
            decision,
            metadata,
            source_nat_static: None,
            leak_incarnation: 0,
            origin,
            protocol: PROTO_TCP,
            tcp_flags: 0x18,
            generation: 0,
            session_id,
            tcp_close_class: 0,
            tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
            rev_packets: 0,
            fwd_packets: 1,
            sibling_last_seen_ns: 0,
            last_served_ns: 1_000,
            pptp_call_ids: 0,
            persistent_lease_hold: None,
            created_ns: 1_000,
            last_activity_ns: 1_000,
            first_held_ns: 0,
            expires_after_ns: 0,
            seen_rg_epoch: 0,
            materialized_workers: 0,
        },
    );
}

#[test]
fn split_rss_worker_adopts_forward_dpi_verdict_19978() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![DpiCustomSignatureSnapshot {
            app_id: 60501,
            name: "allowed-sni".into(),
            category: "web".into(),
            sni_patterns: vec!["allowed.example.com".into()],
            ..Default::default()
        }],
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.policies = vec![PolicyRuleSnapshot {
        name: "permit-allowed-sni-only".into(),
        policy_id: 70,
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["any".into()],
        dynamic_applications: vec!["allowed-sni".into()],
        action: "permit".into(),
        ..Default::default()
    }];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    let dyn_nb = Arc::new(ShardedNeighborMap::new());
    let ha = BTreeMap::new();
    let shared = crate::afxdp::shared_ops::ShardedSharedSessions::new();

    let client = Ipv4Addr::new(10, 0, 1, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let fwd_key = mk_tcp_key_w2(client, server, 51000, 443);
    let rev_key = mk_tcp_key_w2(server, client, 443, 51000);
    let fwd_dec = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, server, 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let rev_dec = SessionDecision {
        resolution: mk_candidate_resolution_w2(24, client, 0x24),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let fwd_meta = mk_basic_meta_w2(1, 2, 24, false);
    let rev_meta = mk_basic_meta_w2(2, 1, 12, true);
    seed_shared_row_20311(&shared, fwd_key.clone(), fwd_dec, fwd_meta.clone(), SessionOrigin::ForwardFlow, 19978_01);
    seed_shared_row_20311(&shared, rev_key.clone(), rev_dec, rev_meta.clone(), SessionOrigin::ReverseFlow, 19978_01);

    let mut worker_a = SessionTable::new();
    assert!(worker_a.install_with_protocol_with_origin(
        fwd_key.clone(),
        fwd_dec,
        fwd_meta.clone(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0x02,
    ));
    worker_a.mark_dpi_pending_appid(&fwd_key);

    let mut worker_b = SessionTable::new();
    assert!(worker_b.install_with_protocol_with_origin(
        rev_key.clone(),
        rev_dec,
        rev_meta.clone(),
        SessionOrigin::SharedMaterialize,
        1_000,
        PROTO_TCP,
        0x12,
    ));

    let ch = build_tls_client_hello_w2("allowed.example.com");
    let (ch_pkt, ch_meta) = build_ipv4_tcp_eth_w2(client, server, 51000, 443, 0x18, &ch);
    let fwd_flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        forward_key: fwd_key.clone(),
    };
    let disp_a = inspect_session_packet_dpi(
        &mut worker_a,
        Some(&shared),
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &fwd_key,
        &fwd_flow,
        fwd_dec,
        &fwd_meta,
        19978_01,
        &ch_pkt,
        ch_meta,
        2_000,
        2,
        true,
    );
    assert!(matches!(disp_a, DpiHookDisposition::Continue { .. }));

    let sh = build_tls_server_hello_w2();
    let (sh_pkt, sh_meta) = build_ipv4_tcp_eth_w2(server, client, 443, 51000, 0x18, &sh);
    let rev_flow = SessionFlow {
        src_ip: IpAddr::V4(server),
        dst_ip: IpAddr::V4(client),
        forward_key: rev_key.clone(),
    };
    let disp_b = inspect_session_packet_dpi(
        &mut worker_b,
        Some(&shared),
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &rev_key,
        &rev_flow,
        rev_dec,
        &rev_meta,
        19978_01,
        &sh_pkt,
        sh_meta,
        3_000,
        3,
        false,
    );
    assert!(
        matches!(disp_b, DpiHookDisposition::Continue { .. }),
        "split-RSS worker B must adopt worker A's verdict instead of denying ServerHello: {disp_b:?}"
    );
    assert_eq!(worker_b.dpi.stats.late_binding_denies, 0);
}

/// #20035 (N09-F4): after a commit adds a leading dynamic-application deny,
/// policy revalidation re-judges already-finalized sessions against their known
/// `app_id` and revokes matching flows instead of stamping them fresh.
#[test]
fn policy_revalidation_rejudges_finalized_dpi_against_dynamic_deny_20035() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/1.0".into(),
            zone: "lan".into(),
            egress_zone: "lan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 24,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2.0".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: 12,
            ..Default::default()
        },
    ];
    snap.policies = vec![
        PolicyRuleSnapshot {
            name: "deny-ssh-dyn".into(),
            policy_id: 80,
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            dynamic_applications: vec!["junos:SSH".into()],
            action: "deny".into(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "permit-rest".into(),
            policy_id: 81,
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            action: "permit".into(),
            ..Default::default()
        },
    ];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    let ssh_app_id = forwarding.dpi_catalog.app_id_for_proto(L7Proto::Ssh);
    let tls_app_id = forwarding.dpi_catalog.app_id_for_proto(L7Proto::Tls);

    let client = Ipv4Addr::new(10, 0, 1, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let ssh_key = mk_tcp_key_w2(client, server, 52000, 443);
    let tls_key = mk_tcp_key_w2(client, server, 52001, 443);
    let decision = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, server, 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let meta_s = mk_basic_meta_w2(1, 2, 24, false);
    let mut sessions = SessionTable::new();
    sessions.set_policy_revalidation_phase(1, false);
    for (k, app) in [(&ssh_key, ssh_app_id), (&tls_key, tls_app_id)] {
        assert!(sessions.install_with_protocol_with_origin(
            k.clone(),
            decision,
            meta_s.clone(),
            SessionOrigin::ForwardFlow,
            1_000,
            PROTO_TCP,
            0x10,
        ));
        sessions.record_dpi_finalization(k, None, app, None, None);
    }

    sessions.set_policy_revalidation_phase(2, false);
    let (_, mut pkt_meta) = build_ipv4_tcp_eth_w2(client, server, 52000, 443, 0x10, &[]);
    pkt_meta.ingress_ifindex = 24;

    let ssh_flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        forward_key: ssh_key.clone(),
    };
    let rev_ssh = policy_revalidation::revalidate_zone_policy_on_session_hit_with_demotion_window(
        &forwarding,
        -1,
        -1,
        &mut sessions,
        &ssh_key,
        &meta_s,
        decision,
        Some(&ssh_flow),
        pkt_meta,
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        2_000,
        2,
        24,
        0,
        SessionOrigin::ForwardFlow,
        None,
        false,
        None,
    );
    assert!(
        rev_ssh.is_some(),
        "already-classified SSH flow MUST be revoked after dynamic junos:SSH deny commit"
    );

    let tls_flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        forward_key: tls_key.clone(),
    };
    let rev_tls = policy_revalidation::revalidate_zone_policy_on_session_hit_with_demotion_window(
        &forwarding,
        -1,
        -1,
        &mut sessions,
        &tls_key,
        &meta_s,
        decision,
        Some(&tls_flow),
        pkt_meta,
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        2_000,
        2,
        24,
        0,
        SessionOrigin::ForwardFlow,
        None,
        false,
        None,
    );
    assert!(
        rev_tls.is_none(),
        "classified TLS control flow must survive dynamic SSH deny commit"
    );
}

/// #20083 (N25a-F1): L7 DPI and forwarding-group re-walk MUST run strictly
/// AFTER input filter and session-hit authority (`foreign_hit_verdict` /
/// `revalidate_zone_policy_on_session_hit_with_demotion_window`) and gated on
/// `foreign_arrival_zone.is_none()`.
#[test]
fn foreign_and_filter_denied_hits_do_not_mutate_dpi_or_fg_20083() {
    let poll_src = include_str!("mod.rs");
    let pos_filter = poll_src
        .find("evaluate_input_filter_on_session_hit_with_logical(")
        .expect("input filter call present");
    let pos_foreign = poll_src
        .find("Some(arrival_zone) => match foreign_hit_verdict(")
        .expect("foreign_hit_verdict call present");
    let pos_dpi_stage = poll_src
        .find("if foreign_arrival_zone.is_none()\n                            && dpi_stage::run_session_hit_dpi_and_fwd_groups(")
        .expect("post-gate foreign-guarded dpi_stage call present");
    assert!(
        pos_filter < pos_foreign && pos_foreign < pos_dpi_stage,
        "DPI + forwarding-group hit stage must execute strictly AFTER input filter and foreign authority"
    );
}

/// #20167 (X05-F4): security-policy `then routing-instance` and
/// `then forwarding-class` must apply on non-dynamic L3/L4 policies even when
/// DPI is disabled and no dynamic-application rule exists.
#[test]
fn non_dynamic_policy_pbr_and_cos_overrides_apply_without_dpi_20167() {
    const LAN_IF: i32 = 24;
    const BLUE_IF: i32 = 12;
    const DEFAULT_IF: i32 = 13;

    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = None;
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/1".into(),
            zone: "lan".into(),
            egress_zone: "lan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: LAN_IF,
            hardware_addr: "02:bf:72:00:01:18".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "10.0.1.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: BLUE_IF,
            routing_instance: "blue".into(),
            hardware_addr: "02:bf:72:00:02:0c".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.50.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/3".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-3".into(),
            ifindex: DEFAULT_IF,
            hardware_addr: "02:bf:72:00:03:0d".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.60.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    ];
    snap.routes = vec![
        RouteSnapshot {
            table: "blue.inet.0".into(),
            family: "inet".into(),
            destination: "198.51.100.20/32".into(),
            next_hops: vec!["172.16.50.254".into()],
            ..Default::default()
        },
        RouteSnapshot {
            table: "inet.0".into(),
            family: "inet".into(),
            destination: "0.0.0.0/0".into(),
            next_hops: vec!["172.16.60.254".into()],
            ..Default::default()
        },
    ];
    snap.neighbors = vec![
        NeighborSnapshot {
            interface: "ge-0-0-2".into(),
            ifindex: BLUE_IF,
            family: "inet".into(),
            ip: "172.16.50.254".into(),
            mac: "00:aa:bb:cc:dd:01".into(),
            state: "reachable".into(),
            ..Default::default()
        },
        NeighborSnapshot {
            interface: "ge-0-0-3".into(),
            ifindex: DEFAULT_IF,
            family: "inet".into(),
            ip: "172.16.60.254".into(),
            mac: "00:aa:bb:cc:dd:02".into(),
            state: "reachable".into(),
            ..Default::default()
        },
    ];
    snap.policies = vec![PolicyRuleSnapshot {
        name: "l4-steer-and-cos".into(),
        policy_id: 90,
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["any".into()],
        action: "permit".into(),
        pbr_routing_instance: "blue".into(),
        cos_forwarding_class: "expedited".into(),
        ..Default::default()
    }];

    let mut forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    forwarding
        .cos
        .forwarding_class_queue
        .insert("expedited".into(), 3);
    assert!(!forwarding.has_dpi);
    assert!(!forwarding.policy.has_dynamic_app_rules());
    assert!(forwarding.policy.has_policy_cos_overrides);

    let client = Ipv4Addr::new(10, 0, 1, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let pol_res = crate::policy::evaluate_policy_result_with_len(
        &forwarding.policy,
        1,
        2,
        IpAddr::V4(client),
        IpAddr::V4(server),
        PROTO_TCP,
        45000,
        443,
        60,
    );
    assert_eq!(pol_res.action, PolicyAction::Permit);
    assert!(!pol_res.pending_appid);

    let mut decision = SessionDecision {
        resolution: mk_candidate_resolution_w2(DEFAULT_IF, Ipv4Addr::new(172, 16, 60, 254), 0x0d),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        forward_key: mk_tcp_key_w2(client, server, 45000, 443),
    };
    let mut cos_ov = (None, None);
    let mut fc_fail = false;
    let sessions = SessionTable::new();
    apply_non_dynamic_policy_overrides_on_miss(
        &sessions,
        &forwarding,
        &Arc::new(ShardedNeighborMap::new()),
        &BTreeMap::new(),
        1,
        &flow,
        &pol_res,
        1,
        2,
        &mut decision,
        &mut cos_ov,
        &mut fc_fail,
    );
    assert_eq!(
        decision.resolution.egress_ifindex, BLUE_IF,
        "non-dynamic policy then routing-instance must steer egress to BLUE_IF"
    );
    assert_eq!(
        decision.install_table_domain,
        crate::session::install_table_identity("blue").0
    );
    assert_eq!(cos_ov.0, Some(3), "non-dynamic policy then forwarding-class must select queue 3");
    assert!(fc_fail, "CoS override must suppress flow cache so hits keep queue 3");
}

/// #20177 (X09-F7): late-DPI PBR steering must update `entry.decision` BEFORE
/// `record_dpi_finalization` emits the HA Update delta, and HA peer import must
/// rehydrate the CoS queue override from synced `app_id`.
#[test]
fn dpi_pbr_steer_emits_post_steer_ha_delta_and_rehydrates_cos_20177() {
    const LAN_IF: i32 = 24;
    const BLUE_IF: i32 = 12;
    const DEFAULT_IF: i32 = 13;

    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/1".into(),
            zone: "lan".into(),
            egress_zone: "lan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: LAN_IF,
            hardware_addr: "02:bf:72:00:01:18".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "10.0.1.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: BLUE_IF,
            routing_instance: "blue".into(),
            hardware_addr: "02:bf:72:00:02:0c".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.50.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/3".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-3".into(),
            ifindex: DEFAULT_IF,
            hardware_addr: "02:bf:72:00:03:0d".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.60.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    ];
    snap.routes = vec![
        RouteSnapshot {
            table: "blue.inet.0".into(),
            family: "inet".into(),
            destination: "198.51.100.20/32".into(),
            next_hops: vec!["172.16.50.254".into()],
            ..Default::default()
        },
        RouteSnapshot {
            table: "inet.0".into(),
            family: "inet".into(),
            destination: "0.0.0.0/0".into(),
            next_hops: vec!["172.16.60.254".into()],
            ..Default::default()
        },
    ];
    snap.neighbors = vec![
        NeighborSnapshot {
            interface: "ge-0-0-2".into(),
            ifindex: BLUE_IF,
            family: "inet".into(),
            ip: "172.16.50.254".into(),
            mac: "00:aa:bb:cc:dd:01".into(),
            state: "reachable".into(),
            ..Default::default()
        },
        NeighborSnapshot {
            interface: "ge-0-0-3".into(),
            ifindex: DEFAULT_IF,
            family: "inet".into(),
            ip: "172.16.60.254".into(),
            mac: "00:aa:bb:cc:dd:02".into(),
            state: "reachable".into(),
            ..Default::default()
        },
    ];
    snap.policies = vec![PolicyRuleSnapshot {
        name: "steer-ssh-blue".into(),
        policy_id: 91,
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["any".into()],
        dynamic_applications: vec!["junos:SSH".into()],
        action: "permit".into(),
        pbr_routing_instance: "blue".into(),
        cos_forwarding_class: "voice".into(),
        ..Default::default()
    }];

    let mut forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    forwarding.cos.forwarding_class_queue.insert("voice".into(), 5);
    let dyn_nb = Arc::new(ShardedNeighborMap::new());
    let ha = BTreeMap::new();
    let client = Ipv4Addr::new(10, 0, 1, 10);
    let server = Ipv4Addr::new(198, 51, 100, 20);
    let key = mk_tcp_key_w2(client, server, 53000, 22);
    let initial_decision = SessionDecision {
        resolution: mk_candidate_resolution_w2(DEFAULT_IF, Ipv4Addr::new(172, 16, 60, 254), 0x0d),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let meta_s = mk_basic_meta_w2(1, 2, LAN_IF as u32, false);

    let mut sessions_a = SessionTable::new();
    assert!(sessions_a.install_with_protocol_with_origin(
        key.clone(),
        initial_decision,
        meta_s.clone(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0x02,
    ));
    sessions_a.mark_dpi_pending_appid(&key);
    let _ = sessions_a.drain_deltas(64);

    let (ssh_pkt, ssh_meta) =
        build_ipv4_tcp_eth_w2(client, server, 53000, 22, 0x18, b"SSH-2.0-OpenSSH_9.0\r\n");
    let flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        forward_key: key.clone(),
    };
    let disp = inspect_session_packet_dpi(
        &mut sessions_a,
        None,
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &key,
        &flow,
        initial_decision,
        &meta_s,
        20177_01,
        &ssh_pkt,
        ssh_meta,
        2_000,
        2,
        true,
    );
    assert!(matches!(
        disp,
        DpiHookDisposition::Steer {
            cos_queue_id: Some(5),
            pbr_override: Some((res, _, _)),
            ..
        } if res.egress_ifindex == BLUE_IF
    ));

    let deltas = sessions_a.drain_deltas(64);
    let update = deltas
        .iter()
        .rev()
        .find(|d| d.kind == SessionDeltaKind::Update)
        .expect("DPI finalization must emit HA Update delta");
    let (blue_domain, blue_check) = crate::session::install_table_identity("blue");
    assert_eq!(update.decision.install_table_domain, blue_domain);
    assert_eq!(update.decision.install_table_check, blue_check);
    assert_eq!(update.decision.resolution.egress_ifindex, BLUE_IF);
    assert_ne!(update.app_id, 0);

    let mut sessions_b = SessionTable::new();
    assert!(sessions_b.install_with_protocol_with_origin(
        key.clone(),
        update.decision,
        meta_s.clone(),
        SessionOrigin::SyncImport,
        2_000,
        PROTO_TCP,
        0x18,
    ));
    sessions_b.seed_dpi_app_id_for_key(&key, update.app_id);
    assert_eq!(sessions_b.dpi_cos_for(&key), (None, None));
    let disp_b = inspect_session_packet_dpi(
        &mut sessions_b,
        None,
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &key,
        &flow,
        update.decision,
        &meta_s,
        20177_01,
        &ssh_pkt,
        ssh_meta,
        3_000,
        3,
        false,
    );
    assert!(
        matches!(
            disp_b,
            DpiHookDisposition::Continue {
                cos_queue_id: Some(5),
                ..
            }
        ),
        "peer B must rehydrate CoS queue 5 from synced app_id, got {disp_b:?}"
    );
    assert_eq!(sessions_b.dpi.rehydrated_cos_override(20177_01), Some((Some(5), None)));
    assert!(
        sessions_b
            .drain_deltas(64)
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update),
        "HA CoS rehydration must not emit a duplicate SessionDeltaKind::Update"
    );
}

/// #19983 (N12-F1): an established flow pinned to a usable forwarding-group
/// member MUST survive a neighbor/FIB/config generation change rather than
/// falling back to ordinary FIB.
#[test]
fn forwarding_group_pinned_member_survives_generation_bump_19983() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.policies.clear();
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/1".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 11,
            hardware_addr: "02:bf:72:00:01:11".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "198.51.101.2/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: 12,
            hardware_addr: "02:bf:72:00:01:12".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "198.51.102.2/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    ];
    snap.routes = vec![RouteSnapshot {
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "0.0.0.0/0".into(),
        next_hops: vec!["198.51.101.1".into()],
        ..Default::default()
    }];
    snap.neighbors = vec![
        NeighborSnapshot {
            interface: "ge-0-0-1".into(),
            ifindex: 11,
            family: "inet".into(),
            ip: "198.51.101.1".into(),
            mac: "02:aa:bb:cc:dd:11".into(),
            state: "reachable".into(),
            ..Default::default()
        },
        NeighborSnapshot {
            interface: "ge-0-0-2".into(),
            ifindex: 12,
            family: "inet".into(),
            ip: "198.51.102.1".into(),
            mac: "02:aa:bb:cc:dd:12".into(),
            state: "reachable".into(),
            ..Default::default()
        },
    ];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "g".into(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![MemberSpec {
                id: 4,
                name: "m2".into(),
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 102, 1))),
                egress_ifindex: 12,
                weight: 100,
                live: true,
                eligible: false, // draining!
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "p".into(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t".into(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });

    let src = Ipv4Addr::new(10, 0, 1, 10);
    let dst = Ipv4Addr::new(203, 0, 113, 50);
    let key = mk_tcp_key_w2(src, dst, 54000, 443);
    let decision = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, Ipv4Addr::new(198, 51, 102, 1), 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let meta_s = mk_basic_meta_w2(1, 2, 6, false);

    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        meta_s.clone(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0x10,
    ));
    sessions.set_fwd_group_decision(&key, FwdDecision::pack(4, true).0);

    let flow = SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: key.clone(),
    };
    let lookup = crate::session::SessionLookup {
        decision,
        metadata: meta_s,
        forwarding_generation: crate::session::ForwardingGenerationStamp::default(),
        aux: crate::session::SessionLookupAux::unknown(),
    };
    let reresolved = crate::afxdp::session_glue::reverse_reply_resolution(
        &sessions,
        None,
        &forwarding,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        2,
        &lookup,
        &key,
        SessionOrigin::ForwardFlow,
        None,
        &flow,
        true, // forwarding_stale!
        crate::afxdp::session_glue::FabricArrival::Command {
            fabric_ingress: false,
        },
        None,
    );
    assert_eq!(
        reresolved.egress_ifindex, 12,
        "draining pinned forwarding-group member 12 must survive neighbor/FIB generation bump instead of falling back to FIB 11"
    );
}

/// #19984 (N12-F2): disabling a member or withdrawing BMP eligibility advances
/// the engine epoch, invalidates usability, and triggers re-decision onto a
/// live sibling while draining members remain pinned.
#[test]
fn forwarding_group_disabled_or_bmp_ineligible_member_redecides_19984() {
    let mut forwarding = ForwardingState::default();
    for (ifx, third, gw, mac_last) in [
        (11, 101u8, Ipv4Addr::new(198, 51, 101, 1), 0x11u8),
        (12, 102u8, Ipv4Addr::new(198, 51, 102, 1), 0x12u8),
    ] {
        let local_ip = Ipv4Addr::new(198, 51, third, 2);
        forwarding.egress.insert(
            ifx,
            EgressInterface {
                bind_ifindex: ifx,
                vlan_id: 0,
                mtu: 1500,
                src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, mac_last],
                zone_id: 2,
                redundancy_group: 0,
                primary_v4: Some(local_ip),
                primary_v6: None,
            },
        );
        forwarding.neighbors.insert(
            (ifx, IpAddr::V4(gw)),
            NeighborEntry {
                mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, mac_last],
            },
        );
    }
    let mk_prog = |m1_live: bool, m1_elig: bool, m1_bit: u32| ProgramSpec {
        groups: vec![GroupSpec {
            name: "g".into(),
            fallback: FallbackAction::Fib,
            gated: m1_bit != 0,
            members: vec![
                MemberSpec {
                    id: 4,
                    name: "m1".into(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))),
                    egress_ifindex: 11,
                    weight: 100,
                    live: m1_live,
                    eligible: m1_elig,
                    elig_tab: 0,
                    elig_bit: m1_bit,
                },
                MemberSpec {
                    id: 5,
                    name: "m2".into(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 102, 1))),
                    egress_ifindex: 12,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: if m1_bit != 0 { 1 << 1 } else { 0 },
                },
            ],
        }],
        policies: vec![PolicySpec {
            name: "p".into(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t".into(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    };

    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));
    let key = mk_tcp_key_w2(
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(203, 0, 113, 50),
        55000,
        443,
    );
    let decision = SessionDecision {
        resolution: mk_candidate_resolution_w2(11, Ipv4Addr::new(198, 51, 101, 1), 0x11),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    forwarding.forwarding_groups.install_program(&mk_prog(true, false, 0));
    let ep1 = forwarding.forwarding_groups.epoch();
    let standing = FwdDecision::pack(4, true);
    assert!(forwarding.forwarding_groups.is_decision_usable(standing, dst));

    forwarding.forwarding_groups.install_program(&mk_prog(false, false, 0));
    let ep2 = forwarding.forwarding_groups.epoch();
    assert!(ep2 > ep1);
    assert!(!forwarding.forwarding_groups.is_decision_usable(standing, dst));
    let redec = rewalk_forwarding_groups_on_member_unusable(
        &forwarding,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        1,
        6,
        &key,
        dst,
        PROTO_TCP,
        0,
        true,
        100,
        standing,
        decision,
    );
    assert!(
        matches!(
            redec,
            ForwardingGroupRewalkOutcome::Resteered {
                decision: dec,
                resolution: res,
            } if dec.member_id() == Some(5) && res.egress_ifindex == 12
        ),
        "disabled member must re-decide to live sibling 5/ifindex 12, got {redec:?}"
    );
    assert_eq!(forwarding.forwarding_groups.stats_snapshot().redecided, 1);

    forwarding.forwarding_groups.install_program(&mk_prog(true, true, 1 << 0));
    let mut b_full = EligBuilder::with_capacity(1);
    b_full.add("203.0.113.0/24".parse().unwrap(), (1 << 0) | (1 << 1));
    forwarding
        .forwarding_groups
        .install_eligibility(0, Some(Arc::new(b_full.build())), EligState::Fresh);
    assert!(forwarding.forwarding_groups.is_decision_usable(standing, dst));
    let ep3 = forwarding.forwarding_groups.epoch();

    let mut b_withdrawn = EligBuilder::with_capacity(1);
    b_withdrawn.add("203.0.113.0/24".parse().unwrap(), 1 << 1);
    forwarding.forwarding_groups.install_eligibility(
        0,
        Some(Arc::new(b_withdrawn.build())),
        EligState::Fresh,
    );
    assert!(forwarding.forwarding_groups.epoch() > ep3);
    assert!(!forwarding.forwarding_groups.is_decision_usable(standing, dst));
    let redec_bmp = rewalk_forwarding_groups_on_member_unusable(
        &forwarding,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        1,
        6,
        &key,
        dst,
        PROTO_TCP,
        0,
        true,
        100,
        standing,
        decision,
    );
    assert!(
        matches!(
            redec_bmp,
            ForwardingGroupRewalkOutcome::Resteered {
                decision: dec,
                resolution: res,
            } if dec.member_id() == Some(5) && res.egress_ifindex == 12
        ),
        "BMP-ineligible member must re-decide to sibling 5/ifindex 12, got {redec_bmp:?}"
    );
}

/// #19985 (N12-F3): late forwarding-group re-steer onto a denied egress zone
/// MUST be rejected even when the session was already stamped Fresh on the
/// original zone pair.
#[test]
fn late_forwarding_group_resteer_checks_new_egress_zone_policy_19985() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.zones = vec![
        ZoneSnapshot { name: "trust".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "isp-a".into(), id: 2, ..Default::default() },
        ZoneSnapshot { name: "isp-b".into(), id: 3, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0.0".into(),
            zone: "trust".into(),
            egress_zone: "trust".into(),
            linux_name: "ge-0-0-0".into(),
            ifindex: 10,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/1.0".into(),
            zone: "isp-a".into(),
            egress_zone: "isp-a".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 11,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2.0".into(),
            zone: "isp-b".into(),
            egress_zone: "isp-b".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: 12,
            ..Default::default()
        },
    ];
    snap.policies = vec![PolicyRuleSnapshot {
        name: "permit-trust-to-isp-a".into(),
        policy_id: 1,
        from_zone: "trust".into(),
        to_zone: "isp-a".into(),
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["any".into()],
        action: "permit".into(),
        ..Default::default()
    }];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);

    let src = Ipv4Addr::new(10, 0, 1, 10);
    let dst = Ipv4Addr::new(203, 0, 113, 50);
    let key = mk_tcp_key_w2(src, dst, 56000, 443);
    let dec_a = SessionDecision {
        resolution: mk_candidate_resolution_w2(11, dst, 0x11),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let dec_b = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, dst, 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let meta_s = mk_basic_meta_w2(1, 2, 10, false);

    let mut sessions = SessionTable::new();
    sessions.set_policy_revalidation_phase(7, false);
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        dec_a,
        meta_s.clone(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0x10,
    ));
    sessions.mark_policy_revalidated(&key, crate::session::PolicyRevalidationKind::LiveEgress);

    let flow = SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: key.clone(),
    };
    let (pkt_bytes, mut pkt_meta) = build_ipv4_tcp_eth_w2(src, dst, 56000, 443, 0x18, &[]);
    pkt_meta.ingress_ifindex = 10;

    assert!(
        judge_late_resteer_zone_policy(
            &forwarding,
            None,
            &mut sessions,
            &key,
            &meta_s,
            dec_b,
            &flow,
            &pkt_bytes,
            pkt_meta,
            false,
            2_000,
        )
        .is_none(),
        "late re-steer into denied trust->isp-b must return None even when trust->isp-a was Fresh"
    );
    assert_eq!(
        judge_late_resteer_zone_policy(
            &forwarding,
            None,
            &mut sessions,
            &key,
            &meta_s,
            dec_a,
            &flow,
            &pkt_bytes,
            pkt_meta,
            false,
            2_000,
        ),
        Some(2),
        "same-zone re-steer must short-circuit Permit with zone 2"
    );
}

/// #20084 (N25a-F2): VRF-scoped next-hop-only member on miss AND late-DPI
/// `ForwardingVerdict::Fib` re-walk MUST resolve in the VRF table, never
/// leaking into `inet.0`.
#[test]
fn forwarding_group_vrf_table_preserved_for_nexthop_and_fib_rewalk_20084() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.policies.clear();
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/1".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 11,
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.10.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: 12,
            routing_instance: "vrf-a".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.20.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    ];
    snap.routes = vec![
        RouteSnapshot {
            table: "inet.0".into(),
            family: "inet".into(),
            destination: "0.0.0.0/0".into(),
            next_hops: vec!["172.16.10.254".into()],
            ..Default::default()
        },
        RouteSnapshot {
            table: "vrf-a.inet.0".into(),
            family: "inet".into(),
            destination: "0.0.0.0/0".into(),
            next_hops: vec!["172.16.20.254".into()],
            ..Default::default()
        },
    ];
    snap.neighbors = vec![
        NeighborSnapshot {
            interface: "ge-0-0-1".into(),
            ifindex: 11,
            family: "inet".into(),
            ip: "172.16.10.254".into(),
            mac: "00:aa:bb:cc:dd:11".into(),
            state: "reachable".into(),
            ..Default::default()
        },
        NeighborSnapshot {
            interface: "ge-0-0-2".into(),
            ifindex: 12,
            family: "inet".into(),
            ip: "172.16.20.254".into(),
            mac: "00:aa:bb:cc:dd:12".into(),
            state: "reachable".into(),
            ..Default::default()
        },
    ];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);

    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "nh-only".into(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![MemberSpec {
                id: 4,
                name: "m-nh".into(),
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
                egress_ifindex: 0,
                weight: 100,
                live: true,
                eligible: true,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![PolicySpec {
            name: "p-vrf".into(),
            ingress_ifindexes: vec![6],
            terms: vec![
                TermSpec {
                    name: "app-to-fib".into(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![42],
                    group_index: None,
                },
                TermSpec {
                    name: "default-group".into(),
                    src_prefixes: vec![],
                    dst_prefixes: vec![],
                    protocols: vec![],
                    src_ports: vec![],
                    dst_ports: vec![],
                    app_ids: vec![],
                    group_index: Some(0),
                },
            ],
        }],
    });

    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let key = mk_tcp_key_w2(
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(203, 0, 113, 10),
        57000,
        443,
    );
    let dyn_nb = Arc::new(ShardedNeighborMap::new());
    let ha = BTreeMap::new();

    let mut miss_res = mk_candidate_resolution_w2(11, Ipv4Addr::new(172, 16, 10, 254), 0x11);
    let (miss_out, miss_dec) = apply_forwarding_groups_on_miss_in_table(
        &forwarding,
        &ha,
        &dyn_nb,
        1,
        6,
        &key,
        dst,
        PROTO_TCP,
        0,
        false,
        100,
        Some("vrf-a.inet.0"),
        &mut miss_res,
    );
    assert_eq!(miss_out, ForwardingGroupMissOutcome::Continue);
    assert_eq!(
        miss_res.egress_ifindex, 12,
        "next-hop-only member in vrf-a.inet.0 must stay in vrf-a (ifindex 12), not inet.0 (11)"
    );

    let (vrf_dom, vrf_chk) = crate::session::install_table_identity("vrf-a");
    let vrf_decision = SessionDecision {
        resolution: miss_res,
        nat: NatDecision::default(),
        install_table_domain: vrf_dom,
        install_table_check: vrf_chk,
    };
    let rewalk = rewalk_forwarding_groups_on_dpi_final_in_table(
        &forwarding,
        &ha,
        &dyn_nb,
        1,
        6,
        &key,
        dst,
        PROTO_TCP,
        42,
        100,
        miss_dec,
        Some(vrf_decision),
    );
    assert!(
        matches!(
            rewalk,
            ForwardingGroupRewalkOutcome::Resteered { resolution: res, .. } if res.egress_ifindex == 12
        ),
        "late-DPI Fib rewalk for vrf-a session must resolve in vrf-a.inet.0 (ifindex 12), got {rewalk:?}"
    );
}

/// #20164 (X04-F2): rebuilding `ForwardingState` after an interface is
/// recreated with a new ifindex MUST automatically rebind forwarding-group
/// policy ingress ifindexes and member egress ifindexes without a commit.
#[test]
fn forwarding_group_rebind_recovers_recreated_ifindex_without_commit_20164() {
    let mk_snap = |in_ifx: i32, out_ifx: i32| {
        let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
        snap.policies.clear();
        snap.zones = vec![
            ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
            ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
        ];
        snap.interfaces = vec![
            InterfaceSnapshot {
                name: "ge-0/0/1".into(),
                zone: "lan".into(),
                egress_zone: "lan".into(),
                linux_name: "ge-0-0-1".into(),
                ifindex: in_ifx,
                hardware_addr: "02:bf:72:00:02:10".into(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.0.1.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/2".into(),
                zone: "wan".into(),
                egress_zone: "wan".into(),
                linux_name: "ge-0-0-2".into(),
                ifindex: out_ifx,
                hardware_addr: "02:bf:72:00:02:20".into(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "172.16.20.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ];
        snap
    };

    let s1 = mk_snap(10, 20);
    let f1 = crate::afxdp::forwarding_build::build_forwarding_state(&s1);
    let req = ForwardingGroupsInstallRequest {
        groups: vec![ForwardingGroupWire {
            name: "g1".into(),
            fallback_drop: true,
            gated: false,
            members: vec![ForwardingGroupMemberWire {
                id: 4,
                name: "m1".into(),
                interface: "ge-0/0/2".into(),
                next_hop: "172.16.20.254".into(),
                weight: 100,
                live: true,
                eligible: true,
                elig_tab: 0,
                elig_bit: 0,
            }],
        }],
        policies: vec![ForwardingPolicyWire {
            name: "p1".into(),
            interfaces: vec!["ge-0/0/1".into()],
            terms: vec![ForwardingPolicyTermWire {
                name: "t1".into(),
                group_index: 0,
                ..Default::default()
            }],
        }],
    };
    let unresolved = f1
        .forwarding_groups
        .install_from_request(
            &req,
            |n| crate::afxdp::coordinator::resolve_forwarding_ifindex_in_state(&f1, n),
            |i| crate::afxdp::coordinator::has_forwarding_egress_in_state(&f1, i),
        )
        .expect("install");
    assert_eq!(unresolved, 0);
    assert!(f1.forwarding_groups.has_policy_for_ifindex(10));
    assert_eq!(
        f1.forwarding_groups
            .pinned_member_if_usable(
                FwdDecision::pack(4, true),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
            )
            .map(|(ifx, _)| ifx),
        Some(20)
    );

    let s2 = mk_snap(110, 120);
    let mut pc = PolicyCounterStore::default();
    let nc = crate::nat::NatCounterStore::default();
    let f2 = crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters_and_previous(
        &s2,
        &mut pc,
        &nc,
        Some(&f1),
    )
    .expect("snapshot rebuild");
    // #20164 (Seat 2 Finding 7): building candidate f2 must NOT mutate live
    // previous f1.forwarding_groups before commit!
    assert!(
        f1.forwarding_groups.has_policy_for_ifindex(10),
        "uncommitted candidate build must not mutate live previous forwarding_groups"
    );
    crate::afxdp::forwarding_build::commit_forwarding_groups_rebind(&f2);
    assert!(
        !f2.forwarding_groups.has_policy_for_ifindex(10),
        "stale ifindex 10 must no longer be bound after commit"
    );
    assert!(
        f2.forwarding_groups.has_policy_for_ifindex(110),
        "recreated ingress ifindex 110 must rebind on committed snapshot refresh"
    );
    assert_eq!(
        f2.forwarding_groups
            .pinned_member_if_usable(
                FwdDecision::pack(4, true),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
            )
            .map(|(ifx, _)| ifx),
        Some(120),
        "recreated member egress ifindex 120 must rebind on committed snapshot refresh"
    );
}

/// #20176 (X09-F6): HA-synced forward session import on standby must preserve
/// the peer's selected forwarding-group uplink instead of re-resolving onto
/// ordinary FIB, and must record the local `FwdDecision` pin.
#[test]
fn forwarding_group_ha_sync_preserves_pinned_member_over_fib_20176() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.policies.clear();
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0".into(),
            zone: "lan".into(),
            egress_zone: "lan".into(),
            linux_name: "ge-0-0-0".into(),
            ifindex: 6,
            hardware_addr: "02:bf:72:00:03:06".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "10.0.1.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/1".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 11,
            hardware_addr: "02:bf:72:00:03:11".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.10.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: 12,
            hardware_addr: "02:bf:72:00:03:12".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.20.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    ];
    snap.routes = vec![RouteSnapshot {
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "0.0.0.0/0".into(),
        next_hops: vec!["172.16.10.254".into()],
        ..Default::default()
    }];
    snap.neighbors = vec![
        NeighborSnapshot {
            interface: "ge-0-0-1".into(),
            ifindex: 11,
            family: "inet".into(),
            ip: "172.16.10.254".into(),
            mac: "00:aa:bb:cc:dd:11".into(),
            state: "reachable".into(),
            ..Default::default()
        },
        NeighborSnapshot {
            interface: "ge-0-0-2".into(),
            ifindex: 12,
            family: "inet".into(),
            ip: "172.16.20.254".into(),
            mac: "00:aa:bb:cc:dd:12".into(),
            state: "reachable".into(),
            ..Default::default()
        },
    ];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "dual-wan".into(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![
                MemberSpec {
                    id: 4,
                    name: "uplink-1".into(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 10, 254))),
                    egress_ifindex: 11,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                },
                MemberSpec {
                    id: 5,
                    name: "uplink-2".into(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 20, 254))),
                    egress_ifindex: 12,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                },
            ],
        }],
        policies: vec![PolicySpec {
            name: "p-ha".into(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t-ha".into(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });

    let src = Ipv4Addr::new(10, 0, 1, 10);
    let dst = Ipv4Addr::new(203, 0, 113, 88);
    let key = mk_tcp_key_w2(src, dst, 58000, 443);
    let peer_res = mk_candidate_resolution_w2(12, Ipv4Addr::new(172, 16, 20, 254), 0x12);
    let synced = SyncedSessionEntry {
        key: key.clone(),
        decision: SessionDecision {
            resolution: peer_res,
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: mk_basic_meta_w2(1, 2, 6, false),
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 1,
        session_id: 20176_01,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        created_ns: 0,
        last_activity_ns: 0,
        first_held_ns: 0,
        expires_after_ns: 0,
        seen_rg_epoch: 0,
        materialized_workers: 0,
    };

    let mut sessions = SessionTable::new();
    let dyn_nb = Arc::new(ShardedNeighborMap::new());
    let ha = BTreeMap::new();
    let queue = Arc::new(WorkerCommandQueue::new());
    queue
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push_back(WorkerCommand::UpsertSynced(synced));
    crate::afxdp::session_glue::apply_worker_commands(
        &queue,
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &ha,
        &dyn_nb,
        2_000,
        &mut std::collections::VecDeque::new(),
    );

    let (installed_dec, _, _) = sessions
        .entry_with_origin_quiet(&key)
        .expect("synced session installed");
    assert_eq!(
        installed_dec.resolution.egress_ifindex, 12,
        "HA-imported session must preserve uplink-2 (ifindex 12) over ordinary FIB uplink-1 (11)"
    );
    let pin = FwdDecision(sessions.fwd_group_decision_for(&key));
    assert_eq!(
        pin.member_id(),
        Some(5),
        "HA-imported session must hold local FwdDecision pin for member 5 (uplink-2)"
    );
}

/// #20167 (Seat 1 F1): dynamic-application rules must NOT leak their CoS/PBR
/// overrides via `rule_overrides_by_counter_idx`, and non-dynamic CoS overrides
/// persist by `session_id` (immune to positional counter-index shifts).
#[test]
fn non_dynamic_policy_cos_excludes_dynamic_rules_and_binds_by_id_20167() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.policies = vec![
        PolicyRuleSnapshot {
            name: "dyn-ssh-gold".into(),
            policy_id: 21,
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            dynamic_applications: vec!["junos:SSH".into()],
            action: "permit".into(),
            cos_forwarding_class: "ef".into(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "static-http-silver".into(),
            policy_id: 22,
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            action: "permit".into(),
            cos_forwarding_class: "af".into(),
            ..Default::default()
        },
    ];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    // Rule 1 (counter_idx 1) has dynamic_applications -> MUST NOT return CoS override.
    assert_eq!(
        forwarding.policy.rule_overrides_by_counter_idx(1),
        (None, None),
        "dynamic-app rule must not leak CoS/PBR overrides through non-dynamic lookup"
    );
    // Rule 2 (counter_idx 2) is static L3/L4 -> returns its CoS forwarding-class.
    assert_eq!(
        forwarding.policy.rule_overrides_by_counter_idx(2),
        (None, Some("af"))
    );
    // Worker-local binding by session_id survives independently of counter_idx.
    let mut sessions = SessionTable::new();
    sessions.dpi.set_policy_cos_override(777, (Some(3), Some(26)));
    assert_eq!(sessions.dpi.policy_cos_override(777), Some((Some(3), Some(26))));
    sessions.dpi.remove_session(777);
    assert_eq!(sessions.dpi.policy_cos_override(777), None);
}

/// #20035 (Seat 1 F2): `sni:`-permitted established flows survive unrelated
/// config commits (both with retained observed host AND on a replica without
/// host string), while sessionless/unmaterialized hits do not unconditionally
/// revoke and reverse-hit revalidation uses real DPI state.
#[test]
fn policy_revalidation_preserves_sni_flow_and_sessionless_declines_20035() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/1".into(),
            zone: "lan".into(),
            egress_zone: "lan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 24,
            hardware_addr: "02:bf:72:00:01:18".into(),
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: 12,
            hardware_addr: "02:bf:72:00:01:0c".into(),
            ..Default::default()
        },
    ];
    snap.policies = vec![PolicyRuleSnapshot {
        name: "allow-good-sni".into(),
        policy_id: 41,
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["any".into()],
        dynamic_applications: vec!["sni:good.example".into()],
        action: "permit".into(),
        ..Default::default()
    }];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    let client = Ipv4Addr::new(10, 0, 1, 10);
    let server = Ipv4Addr::new(198, 51, 100, 44);
    let key = mk_tcp_key_w2(client, server, 51234, 443);
    let decision = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, Ipv4Addr::new(198, 51, 100, 1), 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let meta_s = mk_basic_meta_w2(1, 2, 24, false);
    let flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        forward_key: key.clone(),
    };
    let (_, mut pkt_meta) = build_ipv4_tcp_eth_w2(client, server, 51234, 443, 0x10, &[]);
    pkt_meta.ingress_ifindex = 24;

    // 1. Owning worker retains observed host "good.example" -> Permit across commit.
    let mut sessions = SessionTable::new();
    sessions.set_policy_revalidation_phase(2, false);
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        meta_s.clone(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0x10,
    ));
    let sid = sessions.session_id_for(&key);
    let tls_id = forwarding.dpi_catalog.app_id_for_proto(L7Proto::Tls);
    sessions.seed_dpi_app_id_for_key(&key, tls_id);
    sessions
        .dpi
        .set_observed_host(sid, InlineHostBuf::from_host_bytes(b"good.example"));
    let rev_with_host = policy_revalidation::revalidate_zone_policy_on_session_hit_with_demotion_window(
        &forwarding,
        -1,
        -1,
        &mut sessions,
        &key,
        &meta_s,
        decision,
        Some(&flow),
        pkt_meta,
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        2_000,
        2,
        24,
        0,
        SessionOrigin::ForwardFlow,
        None,
        false,
        None,
    );
    assert!(
        rev_with_host.is_none(),
        "SNI-permitted flow with retained host must survive unrelated config commit"
    );

    // 2. Replica without host string (e.g. HA import) declines rather than
    // falsely revoking a host-permitted flow on implicit default-deny.
    let mut replica = SessionTable::new();
    replica.set_policy_revalidation_phase(2, false);
    assert!(replica.install_with_protocol_with_origin(
        key.clone(),
        decision,
        meta_s.clone(),
        SessionOrigin::SyncImport,
        1_000,
        PROTO_TCP,
        0x10,
    ));
    replica.seed_dpi_app_id_for_key(&key, tls_id);
    let rev_no_host = policy_revalidation::revalidate_zone_policy_on_session_hit_with_demotion_window(
        &forwarding,
        -1,
        -1,
        &mut replica,
        &key,
        &meta_s,
        decision,
        Some(&flow),
        pkt_meta,
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        2_000,
        2,
        24,
        0,
        SessionOrigin::SyncImport,
        None,
        false,
        None,
    );
    assert!(
        rev_no_host.is_none(),
        "replica without host string must decline instead of falsely revoking sni:-permitted flow"
    );

    // 3. Sessionless hit (NoLocalEntry, no DPI state) declines rather than unconditionally revoking.
    let mut empty = SessionTable::new();
    empty.set_policy_revalidation_phase(2, false);
    let rev_sessionless = policy_revalidation::revalidate_zone_policy_on_session_hit_with_demotion_window(
        &forwarding,
        -1,
        -1,
        &mut empty,
        &key,
        &meta_s,
        decision,
        Some(&flow),
        pkt_meta,
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        2_000,
        2,
        24,
        0,
        SessionOrigin::SyncImport,
        None,
        false,
        None,
    );
    assert!(
        rev_sessionless.is_none(),
        "sessionless hit with no DPI state must decline rather than unconditionally revoking"
    );
}

/// #19978 (Seat 1 F3): 5-tuple reuse with a new `session_id` must NOT adopt
/// the prior incarnation's `SyncedDpiState` (ABA guard), and forward
/// finalization must publish the reverse companion key for Worker B materialization.
#[test]
fn split_rss_aba_guard_and_reverse_companion_publish_19978() {
    let shared = crate::afxdp::shared_ops::ShardedSharedSessions::new();
    let client = Ipv4Addr::new(10, 0, 1, 20);
    let server = Ipv4Addr::new(198, 51, 100, 90);
    let fwd_key = mk_tcp_key_w2(client, server, 52000, 443);
    let rev_key = crate::session::reverse_session_key(&fwd_key, NatDecision::default());

    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![DpiCustomSignatureSnapshot {
            app_id: 60502,
            name: "allowed-sni".into(),
            category: "web".into(),
            sni_patterns: vec!["allowed.example.com".into()],
            ..Default::default()
        }],
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.policies = vec![PolicyRuleSnapshot {
        name: "allow-sni".into(),
        policy_id: 61,
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["any".into()],
        dynamic_applications: vec!["allowed-sni".into()],
        action: "permit".into(),
        ..Default::default()
    }];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    let dyn_nb = Arc::new(ShardedNeighborMap::new());
    let ha = BTreeMap::new();

    let mut worker_a = SessionTable::new();
    let decision = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, Ipv4Addr::new(198, 51, 100, 1), 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let fwd_meta = mk_basic_meta_w2(1, 2, 24, false);
    assert!(worker_a.install_with_protocol_with_origin(
        fwd_key.clone(),
        decision,
        fwd_meta.clone(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0x18,
    ));
    let sid_old: u64 = 9978_01;
    seed_shared_row_20311(&shared, fwd_key.clone(), decision, fwd_meta.clone(), SessionOrigin::ForwardFlow, sid_old);
    seed_shared_row_20311(&shared, rev_key.clone(), decision, mk_basic_meta_w2(2, 1, 12, true), SessionOrigin::ReverseFlow, sid_old);
    let ch = build_tls_client_hello_w2("allowed.example.com");
    let (ch_pkt, ch_meta) = build_ipv4_tcp_eth_w2(client, server, 52000, 443, 0x18, &ch);
    let flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        forward_key: fwd_key.clone(),
    };
    let disp_a = inspect_session_packet_dpi(
        &mut worker_a,
        Some(&shared),
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &fwd_key,
        &flow,
        decision,
        &fwd_meta,
        sid_old,
        &ch_pkt,
        ch_meta,
        2_000,
        2,
        true,
    );
    assert!(matches!(disp_a, DpiHookDisposition::Continue { .. }));
    // Forward finalization must publish BOTH forward AND reverse companion keys!
    let rev_shared = shared
        .synced_dpi_state(&rev_key)
        .expect("forward finalization must publish reverse companion key in shared_sessions");
    assert_eq!(rev_shared.app_id, 60502);
    assert_eq!(rev_shared.session_id, sid_old);

    // 5-tuple reuse with a NEW session_id (sid_new != sid_old) must NOT adopt sid_old's verdict!
    let mut worker_new = SessionTable::new();
    assert!(worker_new.install_with_protocol_with_origin(
        fwd_key.clone(),
        decision,
        fwd_meta.clone(),
        SessionOrigin::ForwardFlow,
        3_000,
        PROTO_TCP,
        0x18,
    ));
    let sid_new: u64 = 9978_02;
    let bad_ch = build_tls_client_hello_w2("evil.example.com");
    let (bad_pkt, bad_meta) = build_ipv4_tcp_eth_w2(client, server, 52000, 443, 0x18, &bad_ch);
    let disp_new = inspect_session_packet_dpi(
        &mut worker_new,
        Some(&shared),
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &fwd_key,
        &flow,
        decision,
        &fwd_meta,
        sid_new,
        &bad_pkt,
        bad_meta,
        4_000,
        4,
        true,
    );
    assert!(
        matches!(disp_new, DpiHookDisposition::Deny { .. }),
        "5-tuple reuse with new session_id must NOT adopt prior session's allowed verdict, got {disp_new:?}"
    );
}

/// #20176 / #19983 / #19984 (Seat 2 F5 & F10): first post-failover packet on
/// BOTH eager and lazy `#18792` P1 paths preserves uplink-2 over FIB, two-pass
/// `evaluate_for_ha_import` distinguishes dual-gateway same-ifindex members,
/// and simultaneous `forwarding_stale` + member-down resolves onto a live sibling.
#[test]
fn forwarding_group_first_failover_packet_two_pass_and_stale_redecide_20176() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.policies.clear();
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0".into(),
            zone: "lan".into(),
            egress_zone: "lan".into(),
            linux_name: "ge-0-0-0".into(),
            ifindex: 6,
            hardware_addr: "02:bf:72:00:05:06".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "10.0.1.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/1".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 11,
            hardware_addr: "02:bf:72:00:05:11".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.10.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: 12,
            hardware_addr: "02:bf:72:00:05:12".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "172.16.20.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    ];
    snap.routes = vec![RouteSnapshot {
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "0.0.0.0/0".into(),
        next_hops: vec!["172.16.10.254".into()],
        ..Default::default()
    }];
    snap.neighbors = vec![
        NeighborSnapshot {
            interface: "ge-0-0-1".into(),
            ifindex: 11,
            family: "inet".into(),
            ip: "172.16.10.254".into(),
            mac: "00:aa:bb:cc:dd:11".into(),
            state: "reachable".into(),
            ..Default::default()
        },
        NeighborSnapshot {
            interface: "ge-0-0-1".into(),
            ifindex: 11,
            family: "inet".into(),
            ip: "172.16.10.253".into(),
            mac: "00:aa:bb:cc:dd:13".into(),
            state: "reachable".into(),
            ..Default::default()
        },
        NeighborSnapshot {
            interface: "ge-0-0-2".into(),
            ifindex: 12,
            family: "inet".into(),
            ip: "172.16.20.254".into(),
            mac: "00:aa:bb:cc:dd:12".into(),
            state: "reachable".into(),
            ..Default::default()
        },
    ];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "multi-gw".into(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![
                MemberSpec {
                    id: 4,
                    name: "gw-a-on-11".into(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 10, 254))),
                    egress_ifindex: 11,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                },
                MemberSpec {
                    id: 5,
                    name: "gw-b-on-11".into(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 10, 253))),
                    egress_ifindex: 11,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                },
                MemberSpec {
                    id: 6,
                    name: "uplink-2".into(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 20, 254))),
                    egress_ifindex: 12,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                },
            ],
        }],
        policies: vec![PolicySpec {
            name: "p".into(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t".into(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });

    let src = Ipv4Addr::new(10, 0, 1, 55);
    let dst = Ipv4Addr::new(203, 0, 113, 77);
    // 1. Two-pass match: dual-gateway on same ifindex 11 MUST pick member 5 (gw-b 172.16.10.253), NOT member 4!
    let pkt = crate::forwarding_groups::PacketTuple {
        ingress_ifindex: 6,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        proto: PROTO_TCP,
        src_port: 55000,
        dst_port: 443,
        app_id: 0,
    };
    let out = forwarding
        .forwarding_groups
        .evaluate_for_ha_import(
            &pkt,
            11,
            Some(IpAddr::V4(Ipv4Addr::new(172, 16, 10, 253))),
            true,
        )
        .expect("ha import match");
    assert_eq!(
        out.decision.member_id(),
        Some(5),
        "two-pass HA match must match exact next_hop (member 5) rather than first same-ifindex member 4"
    );

    // 2. First post-failover packet (`hit_origin = SyncImport`, lazy path — empty local `sessions`)
    // MUST keep peer's uplink-2 (ifindex 12) instead of reverting to ordinary FIB (ifindex 11)!
    let key = mk_tcp_key_w2(src, dst, 55000, 443);
    let peer_dec = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, Ipv4Addr::new(172, 16, 20, 254), 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let meta_s = mk_basic_meta_w2(1, 2, 6, false);
    let flow = SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: key.clone(),
    };
    let lookup = crate::session::SessionLookup {
        decision: peer_dec,
        metadata: meta_s.clone(),
        forwarding_generation: crate::session::ForwardingGenerationStamp::default(),
        aux: crate::session::SessionLookupAux::unknown(),
    };
    let empty_sessions = SessionTable::new();
    let shared = crate::afxdp::shared_ops::ShardedSharedSessions::new();
    let first_pkt_res = crate::afxdp::session_glue::reverse_reply_resolution(
        &empty_sessions,
        Some(&shared),
        &forwarding,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        2,
        &lookup,
        &key,
        SessionOrigin::SyncImport,
        None,
        &flow,
        false,
        crate::afxdp::session_glue::FabricArrival::Command {
            fabric_ingress: false,
        },
        None,
    );
    assert_eq!(
        first_pkt_res.egress_ifindex, 12,
        "first post-failover packet on lazy SyncImport hit must preserve uplink-2 (ifindex 12) over FIB (11)"
    );

    // 3. Simultaneous `forwarding_stale` + pinned member down -> resolves onto live sibling!
    forwarding.forwarding_groups.install_program(&ProgramSpec {
        groups: vec![GroupSpec {
            name: "failover-grp".into(),
            fallback: FallbackAction::Fib,
            gated: false,
            members: vec![
                MemberSpec {
                    id: 6,
                    name: "dead-uplink".into(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 10, 254))),
                    egress_ifindex: 11,
                    weight: 100,
                    live: false, // DOWN!
                    eligible: false,
                    elig_tab: 0,
                    elig_bit: 0,
                },
                MemberSpec {
                    id: 7,
                    name: "live-sibling".into(),
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 20, 254))),
                    egress_ifindex: 12,
                    weight: 100,
                    live: true,
                    eligible: true,
                    elig_tab: 0,
                    elig_bit: 0,
                },
            ],
        }],
        policies: vec![PolicySpec {
            name: "p".into(),
            ingress_ifindexes: vec![6],
            terms: vec![TermSpec {
                name: "t".into(),
                src_prefixes: vec![],
                dst_prefixes: vec![],
                protocols: vec![],
                src_ports: vec![],
                dst_ports: vec![],
                app_ids: vec![],
                group_index: Some(0),
            }],
        }],
    });
    let mut local_sessions = SessionTable::new();
    assert!(local_sessions.install_with_protocol_with_origin(
        key.clone(),
        peer_dec,
        meta_s,
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0x10,
    ));
    local_sessions.set_fwd_group_decision(&key, FwdDecision::pack(6, true).0);
    let stale_res = crate::afxdp::session_glue::reverse_reply_resolution(
        &local_sessions,
        Some(&shared),
        &forwarding,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        2,
        &lookup,
        &key,
        SessionOrigin::ForwardFlow,
        None,
        &flow,
        true, // forwarding_stale AND member 6 is DOWN!
        crate::afxdp::session_glue::FabricArrival::Command {
            fabric_ingress: false,
        },
        None,
    );
    assert_eq!(
        stale_res.egress_ifindex, 12,
        "simultaneous forwarding_stale + dead pin 6 must resolve onto live sibling 7 (ifindex 12) instead of FIB (11)"
    );
}

/// #19985 (Seat 2 F9): same-zone forwarding-group re-steer MUST short-circuit
/// Permit so typed ICMP (`junos-icmp-ping`) and host-pattern dynamic-app flows
/// survive intra-zone uplink changes.
#[test]
fn forwarding_group_same_zone_resteer_preserves_icmp_and_host_flows_19985() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "trust".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0".into(),
            zone: "trust".into(),
            egress_zone: "trust".into(),
            linux_name: "ge-0-0-0".into(),
            ifindex: 10,
            hardware_addr: "02:bf:72:00:06:0a".into(),
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/1".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 11,
            hardware_addr: "02:bf:72:00:06:0b".into(),
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: 12,
            hardware_addr: "02:bf:72:00:06:0c".into(),
            ..Default::default()
        },
    ];
    snap.policies = vec![
        PolicyRuleSnapshot {
            name: "allow-icmp-ping".into(),
            policy_id: 71,
            from_zone: "trust".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["junos-icmp-ping".into()],
            action: "permit".into(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "allow-sni-only".into(),
            policy_id: 72,
            from_zone: "trust".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            dynamic_applications: vec!["sni:only.example".into()],
            action: "permit".into(),
            ..Default::default()
        },
    ];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    let src = Ipv4Addr::new(10, 0, 1, 88);
    let dst = Ipv4Addr::new(198, 51, 100, 88);
    let icmp_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        src_port: 42,
        dst_port: 0,
        discriminator: TunnelDiscriminator::default(),
        routing_domain: 0,
    };
    let dec_wan2 = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, Ipv4Addr::new(172, 16, 20, 1), 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let meta_s = mk_basic_meta_w2(1, 2, 10, false);
    let mut sessions = SessionTable::new();
    let (icmp_pkt, mut icmp_meta) = build_ipv4_icmp_echo_eth_w2(src, dst, 8, 0, 42);
    icmp_meta.ingress_ifindex = 10;
    let flow = SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: icmp_key.clone(),
    };
    assert_eq!(
        judge_late_resteer_zone_policy(
            &forwarding,
            None,
            &mut sessions,
            &icmp_key,
            &meta_s,
            dec_wan2,
            &flow,
            &icmp_pkt,
            icmp_meta,
            false,
            2_000,
        ),
        Some(2),
        "same-zone re-steer from wan(11) to wan(12) must short-circuit Permit for typed ICMP"
    );
}

/// #20177 (Seat 2 F8): finalized non-CoS flow caches `(None, None)` after one
/// rehydration probe so subsequent packets never re-walk policy, and reverse
/// packets resolve CoS against the forward egress interface.
#[test]
fn dpi_ha_cos_rehydration_caches_miss_once_and_uses_forward_egress_20177() {
    let mut snap = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snap.dpi_config = Some(DpiConfigSnapshot {
        enabled: true,
        ..Default::default()
    });
    snap.zones = vec![
        ZoneSnapshot { name: "lan".into(), id: 1, ..Default::default() },
        ZoneSnapshot { name: "wan".into(), id: 2, ..Default::default() },
    ];
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/1".into(),
            zone: "lan".into(),
            egress_zone: "lan".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 24,
            hardware_addr: "02:bf:72:00:07:18".into(),
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".into(),
            zone: "wan".into(),
            egress_zone: "wan".into(),
            linux_name: "ge-0-0-2".into(),
            ifindex: 12,
            hardware_addr: "02:bf:72:00:07:0c".into(),
            ..Default::default()
        },
    ];
    snap.policies = vec![
        PolicyRuleSnapshot {
            name: "ssh-gold".into(),
            policy_id: 81,
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            dynamic_applications: vec!["junos:SSH".into()],
            action: "permit".into(),
            cos_forwarding_class: "gold".into(),
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "tls-plain".into(),
            policy_id: 82,
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            dynamic_applications: vec!["junos:TLS".into()],
            action: "permit".into(),
            ..Default::default()
        },
    ];
    let mut forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    // Queue 6 configured ONLY on WAN egress ifindex 12 (NOT LAN ifindex 24!).
    let mut wan_cos = crate::afxdp::CoSInterfaceConfig {
        shaping_rate_bytes: 0,
        burst_bytes: 0,
        default_queue: 0,
        dscp_classifier: String::new(),
        ieee8021_classifier: String::new(),
        inet_precedence_classifier: String::new(),
        dscp_queue_by_dscp: [0; 64],
        ieee8021_queue_by_pcp: [0; 8],
        inet_precedence_queue_by_prec: [u8::MAX; 8],
        queue_by_forwarding_class: FastMap::default(),
        queues: Vec::new(),
        queue_id_bitmap: [0; 4],
        oversubscription_policy: crate::afxdp::CoSOversubscriptionPolicy::Proportional,
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
    };
    wan_cos.queue_by_forwarding_class.insert("gold".into(), 6);
    forwarding.cos.interfaces.insert(12, wan_cos);

    let client = Ipv4Addr::new(10, 0, 1, 30);
    let server = Ipv4Addr::new(198, 51, 100, 30);
    let fwd_key = mk_tcp_key_w2(client, server, 53100, 22);
    let rev_key = crate::session::reverse_session_key(&fwd_key, NatDecision::default());
    let fwd_dec = SessionDecision {
        resolution: mk_candidate_resolution_w2(12, Ipv4Addr::new(198, 51, 100, 1), 0x12),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let rev_dec = SessionDecision {
        resolution: mk_candidate_resolution_w2(24, client, 0x24),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let fwd_meta = mk_basic_meta_w2(1, 2, 24, false);
    let rev_meta = mk_basic_meta_w2(2, 1, 12, true);

    let mut sessions = SessionTable::new();
    let dyn_nb = Arc::new(ShardedNeighborMap::new());
    let ha = BTreeMap::new();
    assert!(sessions.install_with_protocol_with_origin(
        fwd_key.clone(),
        fwd_dec,
        fwd_meta,
        SessionOrigin::SyncImport,
        1_000,
        PROTO_TCP,
        0x18,
    ));
    let ssh_sid = sessions.session_id_for(&fwd_key);
    let ssh_id = forwarding.dpi_catalog.app_id_for_proto(L7Proto::Ssh);
    sessions.seed_dpi_app_id_for_key(&fwd_key, ssh_id);

    // Reverse packet arrives with client-facing egress 24 -> MUST resolve CoS
    // against forward egress 12 (queue 6), not 24!
    let (rev_pkt, rev_pkt_meta) = build_ipv4_tcp_eth_w2(server, client, 22, 53100, 0x18, b"ok");
    let rev_flow = SessionFlow {
        src_ip: IpAddr::V4(server),
        dst_ip: IpAddr::V4(client),
        forward_key: rev_key.clone(),
    };
    let disp_rev = inspect_session_packet_dpi(
        &mut sessions,
        None,
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &rev_key,
        &rev_flow,
        rev_dec,
        &rev_meta,
        ssh_sid,
        &rev_pkt,
        rev_pkt_meta,
        2_000,
        2,
        false,
    );
    assert!(
        matches!(
            disp_rev,
            DpiHookDisposition::Continue {
                cos_queue_id: Some(6),
                ..
            }
        ),
        "reverse packet CoS rehydration must use forward egress 12 (queue 6), got {disp_rev:?}"
    );

    // Non-CoS TLS flow caches `(None, None)` after first probe (no per-packet policy walk).
    let tls_key = mk_tcp_key_w2(client, server, 53101, 443);
    assert!(sessions.install_with_protocol_with_origin(
        tls_key.clone(),
        fwd_dec,
        mk_basic_meta_w2(1, 2, 24, false),
        SessionOrigin::SyncImport,
        1_000,
        PROTO_TCP,
        0x18,
    ));
    let tls_sid = sessions.session_id_for(&tls_key);
    let tls_id = forwarding.dpi_catalog.app_id_for_proto(L7Proto::Tls);
    sessions.seed_dpi_app_id_for_key(&tls_key, tls_id);
    assert_eq!(sessions.dpi.rehydrated_cos_override(tls_sid), None);
    let (tls_pkt, tls_pkt_meta) = build_ipv4_tcp_eth_w2(client, server, 53101, 443, 0x18, b"data");
    let tls_flow = SessionFlow {
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        forward_key: tls_key.clone(),
    };
    let _ = inspect_session_packet_dpi(
        &mut sessions,
        None,
        &forwarding,
        &dyn_nb,
        &ha,
        -1,
        -1,
        &tls_key,
        &tls_flow,
        fwd_dec,
        &mk_basic_meta_w2(1, 2, 24, false),
        tls_sid,
        &tls_pkt,
        tls_pkt_meta,
        2_000,
        2,
        false,
    );
    assert_eq!(
        sessions.dpi.rehydrated_cos_override(tls_sid),
        Some((None, None)),
        "non-CoS finalized flow must record (None, None) sentinel so subsequent packets skip policy walk"
    );
}
