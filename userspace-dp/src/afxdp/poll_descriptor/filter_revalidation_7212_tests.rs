// #7212: the established-session-hit input-filter re-evaluation gate
// (`evaluate_input_filter_on_session_hit`).
//
// These cells drive the helper directly, so they can vary one axis at a time —
// family, logical VLAN unit, filter shape, stamp freshness. The END-TO-END
// revocation (teardown + the pinned permitted-SNAT case) is driven through the
// real poll loop in `afxdp/tests_filter_revocation_7212.rs`.

use super::*;
use crate::afxdp::forwarding_build::build_forwarding_state;
use crate::afxdp::test_fixtures::policy_deny_snapshot;
use crate::ip_proto::PROTO_TCP;
use crate::session::{SessionKey, SessionMetadata, SessionOrigin};
use crate::test_zone_ids::*;
use crate::{
    FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceAddressSnapshot, InterfaceSnapshot,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The LAN-side interface every cell attaches its input filter to. It is the
/// ingress of the `policy_deny_snapshot` topology's `reth1.0`.
const LAN_IFINDEX: i32 = 24;
/// A VLAN sub-interface added on a DIFFERENT physical parent, so a
/// physical-keyed lookup would resolve no filter at all and a logical-keyed one
/// resolves this unit's own.
const VLAN_PARENT_IFINDEX: i32 = 11;
const VLAN_UNIT_IFINDEX: i32 = 13;
const VLAN_ID: i32 = 50;

fn deny_term(name: &str, dport: &str) -> FirewallTermSnapshot {
    FirewallTermSnapshot {
        name: name.into(),
        protocols: vec!["tcp".into()],
        destination_ports: vec![dport.into()],
        action: "discard".into(),
        syslog: false,
        reject_message_type: String::new(),
        ..Default::default()
    }
}

fn accept_term(name: &str, dport: &str) -> FirewallTermSnapshot {
    FirewallTermSnapshot {
        action: "accept".into(),
        ..deny_term(name, dport)
    }
}

/// Build a forwarding state from the shared LAN/WAN topology with `terms`
/// attached as the inet (or inet6) INPUT filter of `ifindex`.
fn forwarding_with_input_filter(
    ifindex: i32,
    v6: bool,
    terms: Vec<FirewallTermSnapshot>,
) -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: if v6 { "inet6".into() } else { "inet".into() },
        terms,
        ..Default::default()
    }];
    // A second VLAN unit on a different physical parent, used only by the VLAN
    // cell. Harmless elsewhere: nothing attaches a filter to it there.
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth0.50".into(),
        zone: "lan".into(),
        linux_name: "ge-0-0-0.50".into(),
        ifindex: VLAN_UNIT_IFINDEX,
        parent_ifindex: VLAN_PARENT_IFINDEX,
        vlan_id: VLAN_ID,
        ..Default::default()
    });
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == ifindex {
            if v6 {
                iface.filter_input_v6 = "edge-in".into();
            } else {
                iface.filter_input_v4 = "edge-in".into();
            }
        }
    }
    build_forwarding_state(&snapshot)
}

/// The exact stale-hit shape for #10467: the live filter now steers this
/// tuple into `blue`, while `blue.inet.0` has only an unrelated connected
/// prefix and therefore no route to the destination. The MAIN table in the
/// shared fixture does have a default route; a hit that keeps its cached MAIN
/// decision would therefore be observably wrong.
fn forwarding_with_empty_blue_pbr() -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![pbr_term("pbr-route", "5201", "accept")],
        ..Default::default()
    }];
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "blue0".into(),
        zone: "lan".into(),
        routing_instance: "blue".into(),
        linux_name: "blue0".into(),
        ifindex: 101,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.250.0.1/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    build_forwarding_state(&snapshot)
}

fn forwarding_with_empty_blue_per_packet_pbr() -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    let mut term = pbr_term("pbr-syn", "5201", "accept");
    term.tcp_flags = Some(crate::tcp_flags::TCP_SYN);
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![term],
        ..Default::default()
    }];
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "blue0".into(),
        zone: "lan".into(),
        routing_instance: "blue".into(),
        linux_name: "blue0".into(),
        ifindex: 101,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.250.0.1/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    build_forwarding_state(&snapshot)
}

/// Native RI membership is the route-table fallback when no PBR term matches.
/// Keep this fixture separate from the empty-VRF PBR fixture so the fallback
/// identity is exercised without an explicit route-lookup-affecting filter.
fn forwarding_with_native_blue_ri() -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    let (domain, _) = crate::session::install_table_identity("blue");
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.routing_instance = "blue".into();
            iface.routing_domain = domain;
        }
    }
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "blue0".into(),
        zone: "lan".into(),
        routing_instance: "blue".into(),
        routing_domain: domain,
        linux_name: "blue0".into(),
        ifindex: 101,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.250.0.1/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    build_forwarding_state(&snapshot)
}

/// The shared topology with a DIFFERENT inet INPUT filter on each of two
/// interfaces: `permit` on `a`, `deny` on `b`.
fn forwarding_with_two_input_filters(
    a: i32,
    permit: Vec<FirewallTermSnapshot>,
    b: i32,
    deny: Vec<FirewallTermSnapshot>,
) -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![
        FirewallFilterSnapshot {
            name: "on-a".into(),
            family: "inet".into(),
            terms: permit,
            ..Default::default()
        },
        FirewallFilterSnapshot {
            name: "on-b".into(),
            family: "inet".into(),
            terms: deny,
            ..Default::default()
        },
    ];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == a {
            iface.filter_input_v4 = "on-a".into();
        } else if iface.ifindex == b {
            iface.filter_input_v4 = "on-b".into();
        }
    }
    build_forwarding_state(&snapshot)
}

fn v4_flow(dst_port: u16) -> SessionFlow {
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: src,
            dst_ip: dst,
            src_port: 12345,
            dst_port,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    }
}

fn v6_flow(dst_port: u16) -> SessionFlow {
    let src = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0x61, 0, 0, 0, 0x102));
    let dst = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0x80, 0, 0, 0, 0x200));
    SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: src,
            dst_ip: dst,
            src_port: 12345,
            dst_port,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    }
}

fn meta(ingress_ifindex: u32, vlan: u16, v6: bool) -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex,
        ingress_vlan_id: vlan,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len: 54,
        addr_family: if v6 {
            libc::AF_INET6 as u8
        } else {
            libc::AF_INET as u8
        },
        protocol: PROTO_TCP,
        ..UserspaceDpMeta::default()
    }
}

/// #7212: `ingress_ifindex` is `LAN_IFINDEX`, the interface the cells then probe
/// against, so it is the exact `(generation, ingress)` pair an install that
/// stamped LIVE would write. Probing a DIFFERENT interface would report stale
/// for the wrong reason and stay green against such an install.
fn metadata() -> SessionMetadata {
    SessionMetadata { forward_wire_alias_origin: false, ingress_zone: TEST_LAN_ZONE_ID,
    egress_zone: TEST_WAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: LAN_IFINDEX as u32,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: 0,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, }
}

fn decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

/// Install `flow` as an established session stamped under generation
/// `stamped_gen`, with the table now publishing `live_gen`.
/// Install `flow` as an established session, with the table publishing
/// `live_gen`.
///
/// The install itself stamps `FilterRevalidationStamp::UNVALIDATED` (#7212: no
/// static verdict has been derived for the ENTRY yet, whichever direction it
/// is), so the session is stale on its next packet by construction. The
/// `revalidated_on` argument, when `Some`, then marks it revalidated on that
/// logical ingress under `live_gen` — which is how a cell asks for a
/// NOT-stale session.
fn table_with_session(
    flow: &SessionFlow,
    live_gen: u64,
    revalidated_on: Option<i32>,
) -> SessionTable {
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(live_gen);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        decision(),
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    if let Some(ifindex) = revalidated_on {
        sessions.mark_filter_revalidated(&flow.forward_key, ifindex);
    }
    sessions
}

/// The shared LAN->WAN TCP SYN frame: 10.0.61.102:12345 -> 172.16.80.200:5201,
/// the exact tuple `v4_flow(5201)` names.
///
/// A zero-filled buffer would be enough for the STATIC cells — no static term
/// reads a packet byte — but it is NOT enough for the per-packet cell: a
/// `tcp-flags` term requires `TermMatchExtra::l4_present`, which
/// `term_match_extra_from_frame` derives from the frame, so a synthetic buffer
/// makes that term fail closed and the cell would assert Accept for a reason
/// that has nothing to do with the code under test. Using one real frame
/// everywhere removes that class of fixture lie.
fn frame() -> Vec<u8> {
    crate::afxdp::tests_support::build_policy_deny_tcp_syn_frame(
        crate::afxdp::tests_support::TEST_LAN_MAC,
    )
}

/// A static `then discard` attached after the session was established revokes
/// it on the next packet: the helper reports a non-Accept action AND flags the
/// verdict as a REVOCATION, which is what makes the caller tear the pair down
/// rather than merely drop the packet.
#[test]
fn static_discard_revokes_a_stale_stamped_session_7212() {
    let forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, false, vec![deny_term("no-5201", "5201")]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    let (hit, already_counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    let hit = hit.expect("a newly-denied stale session must produce a verdict");
    assert!(
        already_counted,
        "stale DENY must report its counted evaluator"
    );
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(
        hit.revoked_key.as_ref() == Some(&flow.forward_key),
        "a static-filter verdict must revoke the SESSION, not just drop the \
         packet, and must name the entry it judged"
    );
}

/// THE pinned acceptance case, at the helper level: a session the same
/// interface's filter still PERMITS is not touched — no verdict is returned at
/// all — and its SNAT translated port is unchanged. This is the whole reason
/// #5858's interface-keyed family purge was rejected: a purged permitted SNAT
/// flow reinstalls on a DIFFERENT translated port and breaks.
///
/// The deny term is present and matches a SIBLING port on the SAME interface,
/// so the filter is genuinely one that can deny; an all-accept filter would
/// make this pass for the wrong reason.
#[test]
fn a_still_permitted_session_keeps_its_snat_translation_7212() {
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![deny_term("no-ssh", "22"), accept_term("web", "5201")],
    );
    let flow = v4_flow(5201);

    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    let mut snat = decision();
    snat.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)));
    snat.nat.rewrite_src_port = Some(40001);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        snat,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));

    let (hit, already_counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    assert!(
        hit.is_none(),
        "a still-permitted session must produce no verdict, no counter and no log"
    );
    assert!(
        !already_counted,
        "static ACCEPT revalidation returns no counted evaluator"
    );
    let lookup = sessions
        .lookup(&flow.forward_key, 2_000, 0)
        .expect("the permitted session must survive the revalidation");
    assert_eq!(
        lookup.decision.nat.rewrite_src_port,
        Some(40001),
        "the translated port must be unchanged — a purge-and-recreate hands out \
         a different one and breaks the flow"
    );
    assert_eq!(
        lookup.decision.nat.rewrite_src,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)))
    );
    assert!(
        !sessions.filter_revalidation_stale(&flow.forward_key, LAN_IFINDEX),
        "an Accept verdict must re-stamp, or every later packet re-derives it"
    );
}

/// The STAMP is the gate, not the filter. A session whose verdict was already
/// computed under the live generation is not re-derived, so no work is done and
/// nothing is revoked.
///
/// This state is unreachable in production for a DENIED flow — the install-time
/// verdict and the install-time stamp come from the same generation, so a
/// session stamped at the live generation was admitted by this very filter —
/// but it is exactly the state that distinguishes "re-derive when stale" from
/// "re-derive on every packet", and only a fresh-stamp row can show that.
#[test]
fn a_fresh_stamp_skips_the_revalidation_entirely_7212() {
    let forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, false, vec![deny_term("no-5201", "5201")]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));

    let (hit, already_counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    assert!(
        hit.is_none(),
        "a session already revalidated under the live generation must not be \
         re-derived"
    );
    assert!(
        !already_counted,
        "Fresh static ACCEPT has no counted evaluator"
    );
}

/// inet6 parity. The family selects a different fast map, and a v4-only
/// implementation would leave every IPv6 session unrevoked.
#[test]
fn static_discard_revokes_an_ipv6_session_7212() {
    let forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, true, vec![deny_term("no-5201", "5201")]);
    let flow = v6_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, true),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("v6 verdict");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(hit.revoked_key.is_some());
}

/// The filter is resolved through the LOGICAL VLAN unit, not the physical
/// parent. The filter is attached to unit ifindex 13 and the packet arrives on
/// physical ifindex 11 with VID 50; a physical-keyed lookup finds NO filter and
/// revokes nothing.
#[test]
fn static_discard_resolves_through_the_vlan_logical_unit_7212() {
    let forwarding =
        forwarding_with_input_filter(VLAN_UNIT_IFINDEX, false, vec![deny_term("no-5201", "5201")]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(VLAN_PARENT_IFINDEX as u32, VLAN_ID as u16, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("the VLAN unit's own filter must be found");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(hit.revoked_key.is_some());
}

/// Term ORDER decides. The same two terms with the accept first must permit;
/// reversing them must revoke. A single-order fixture would pass for an
/// implementation that ignored ordering entirely.
#[test]
fn term_order_decides_the_static_verdict_7212() {
    for (accept_first, want_revoked) in [(true, false), (false, true)] {
        let terms = if accept_first {
            vec![accept_term("web", "5201"), deny_term("no-5201", "5201")]
        } else {
            vec![deny_term("no-5201", "5201"), accept_term("web", "5201")]
        };
        let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, terms);
        let flow = v4_flow(5201);
        let mut sessions = table_with_session(&flow, 7, None);
        let (hit, _) = evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &flow.forward_key,
            &frame(),
            Some(&flow),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            0,
        );
        assert_eq!(
            hit.is_some_and(|h| h.revoked_key.is_some()),
            want_revoked,
            "accept_first={accept_first}: first match wins"
        );
    }
}

/// `from source-address ... except` inverts the address match, so the same deny
/// term revokes or does not depending only on the `except` bit.
#[test]
fn source_address_except_inverts_the_static_verdict_7212() {
    for (except, want_revoked) in [(false, true), (true, false)] {
        let mut term = deny_term("no-5201", "5201");
        term.source_addresses = vec!["10.0.61.102/32".into()];
        term.source_except = except;
        let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![term]);
        let flow = v4_flow(5201);
        let mut sessions = table_with_session(&flow, 7, None);
        let (hit, _) = evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &flow.forward_key,
            &frame(),
            Some(&flow),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            0,
        );
        assert_eq!(
            hit.is_some_and(|h| h.revoked_key.is_some()),
            want_revoked,
            "except={except}: the deny applies only when the address matches"
        );
    }
}

/// DETACH is strictly loosening: with no filter attached, a stale stamp
/// produces no verdict and nothing is revoked.
#[test]
fn detaching_the_filter_revokes_nothing_7212() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = Vec::new();
    let forwarding = build_forwarding_state(&snapshot);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    let (hit, already_counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    assert!(hit.is_none());
    assert!(
        !already_counted,
        "no-filter session hit must report no counted evaluator"
    );
}

#[test]
fn no_flow_hit_reports_no_counted_evaluator_10566() {
    let forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, false, vec![deny_term("no-5201", "5201")]);
    let flow = v4_flow(5201);
    let mut sessions = SessionTable::new();
    let (hit, already_counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        None,
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    assert!(
        hit.is_none(),
        "no-flow input cannot produce a filter verdict"
    );
    assert!(
        !already_counted,
        "no-flow session hit must report no counted evaluator"
    );
}

/// A filter whose verdict VARIES per packet (#1430 DSCP / #2362 per-packet L4)
/// keeps its per-packet re-evaluation and must NEVER be flagged as a
/// revocation: its verdict is about THIS packet and says nothing about the
/// flow. A tcp-flags term denying a packet with no SYN set would otherwise tear
/// down the whole session on one mid-stream segment.
#[test]
fn a_per_packet_filter_drops_the_packet_without_revoking_the_session_7212() {
    let mut term = deny_term("no-syn-5201", "5201");
    term.tcp_flags = Some(crate::tcp_flags::TCP_SYN);
    let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![term]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.tcp_flags = crate::tcp_flags::TCP_SYN;
    let (hit, already_counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    let hit = hit.expect("a per-packet filter is re-evaluated on every hit");
    assert!(
        already_counted,
        "per-packet session-hit evaluation must report its counted evaluator"
    );
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(
        hit.revoked_key.is_none(),
        "a per-packet verdict must drop the packet, never revoke the session"
    );
    assert!(
        sessions.filter_revalidation_stale(&flow.forward_key, LAN_IFINDEX),
        "the per-packet arm must not consume the static revalidation stamp"
    );
}
/// #13651 (D5-17): a MIXED filter — a flow-invariant `then discard` term plus
/// a term that makes the FILTER vary per packet (here a DSCP term) — must not
/// hide the static deny behind the per-packet arm. The filter-wide
/// `varies_per_packet_within_flow()` flag used to route every hit to the
/// per-packet arm with `revoked_key: None`, so a newly committed static
/// 5-tuple deny dropped packets one by one while the session pair, its
/// reverse companion and its flow-cache slots stayed alive. When the static
/// (flow-level) deny is the winning terminal term, it revokes, naming the
/// canonical key, exactly like the pure-static #7212 arm.
#[test]
fn mixed_filter_static_discard_revokes_the_session_13651() {
    let mut dscp_accept = accept_term("ef-accept", "5201");
    dscp_accept.dscp_values = vec![46];
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![deny_term("blocked-5201", "5201"), dscp_accept],
    );
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    let (hit, already_counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    let hit = hit.expect("the static deny must produce a verdict");
    assert!(already_counted, "the counted per-packet evaluator ran");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert_eq!(
        hit.revoked_key.as_ref(),
        Some(&flow.forward_key),
        "a flow-invariant deny inside a mixed (per-packet-varying) filter \
         must revoke the session pair, not merely drop this packet"
    );
    assert!(
        sessions.filter_revalidation_stale(&flow.forward_key, LAN_IFINDEX),
        "a DENY must leave the stamp stale: if the teardown does not take, \
         the next packet re-derives the deny instead of forwarding"
    );
}

/// #13651: mixed-filter per-packet denies remain packet-scoped. The flow's
/// DSCP discard is the first matching terminal term; the later static deny
/// must not cause revocation merely because it matches the same 5-tuple.
#[test]
fn mixed_filter_dscp_discard_does_not_revoke_the_session_13651() {
    let mut dscp_deny = deny_term("ef-discard", "5201");
    dscp_deny.dscp_values = vec![0];
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![dscp_deny, deny_term("blocked-5201", "5201")],
    );
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    let hit = hit.expect("the per-packet DSCP discard drops this packet");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(
        hit.revoked_key.is_none(),
        "a DSCP-dependent deny must not revoke the session pair"
    );
}

/// #13651 guard: the mixed-filter revocation is gated on the same stamp as
/// the pure-static arm. A session already judged FRESH under the live
/// (generation, ingress) pair is dropped per-packet only — the revocation
/// fires once per session per generation, on the stale packet.
#[test]
fn mixed_filter_static_discard_does_not_revoke_a_fresh_session_13651() {
    let mut dscp_accept = accept_term("ef-accept", "5201");
    dscp_accept.dscp_values = vec![46];
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![deny_term("blocked-5201", "5201"), dscp_accept],
    );
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));

    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    let hit = hit.expect("the per-packet deny still drops this packet");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(
        hit.revoked_key.is_none(),
        "a fresh-stamped session is not re-revoked on every dropped packet"
    );
}

/// #13651 guard: with NO local entry (the #8114 sessionless shape) there is
/// nothing to tear down, so the mixed-filter deny drops only this packet and
/// names no key — revoking on a resolved-but-unstored tuple would hand the
/// caller a key that names nothing, or worse, another session's.
#[test]
fn mixed_filter_static_discard_without_local_entry_revokes_nothing_13651() {
    let mut dscp_accept = accept_term("ef-accept", "5201");
    dscp_accept.dscp_values = vec![46];
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![deny_term("blocked-5201", "5201"), dscp_accept],
    );
    let flow = v4_flow(5201);
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);

    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    let hit = hit.expect("the per-packet deny still drops this packet");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert_eq!(
        hit.revoked_key, None,
        "there is no entry to revoke; naming one would hand the caller a \
         key that names nothing"
    );
}

/// The REPLY direction of a source-NAT'd flow, reached through the NAT
/// reverse-translated ALIAS index, must revalidate too — and the verdict must
/// name the entry's CANONICAL key, not the translated tuple the packet carried.
///
/// The subject is a reverse entry whose WIRE and CANONICAL keys diverge — the
/// shape the reverse-translated ALIAS index exists for. `lookup_with_origin`
/// finds such an entry through that index, so
/// `ResolvedFlowSessionDecision::key` is the wire tuple and names no entry in
/// the PRIMARY index. A primary-index-only stamp probe answers "not stale" for
/// it forever: never revalidated, never revoked, never re-stamped, so a
/// `then discard` on its ingress interface does nothing to it. The teardown has
/// the same dependency — handed the wire tuple it would delete nothing — which
/// is why the verdict carries the resolved key rather than a bool.
///
/// An ORDINARY source-NAT reply is not this shape and the fixture does not claim
/// to be one: the pair install stores the reverse companion under
/// `reverse_session_key(forward, nat)`, which is already the wire reply tuple,
/// so that reply resolves primary. The fixture builds the divergence directly,
/// which is what the alias index is reached by.
///
/// The fixture is built so the two keys genuinely DIFFER (an address rewrite
/// plus a port rewrite on the reverse entry); with `NatDecision::default()` the
/// translation is the identity, the alias path is never taken, and the cell
/// would pass against the primary-index-only version it exists to catch. The
/// deny term matches the reply's ON-WIRE destination port, because that is the
/// tuple an input filter on the ingress interface sees — the packet has not been
/// un-translated yet.
#[test]
fn a_snat_reply_reached_through_the_nat_alias_is_revalidated_7212() {
    let forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, false, vec![deny_term("no-pool", "40001")]);
    // The reverse entry is keyed on the UNTRANSLATED reply tuple; the wire
    // reply carries the translated one.
    let reverse_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        src_port: 5201,
        dst_port: 12345,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mut reverse_decision = decision();
    reverse_decision.nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)));
    reverse_decision.nat.rewrite_dst_port = Some(40001);
    let mut reverse_metadata = metadata();
    reverse_metadata.is_reverse = true;

    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        reverse_key.clone(),
        reverse_decision,
        reverse_metadata,
        SessionOrigin::ReverseFlow,
        1_000,
        PROTO_TCP,
        0,
    ));

    // What the poll path holds for this packet: the WIRE (translated) tuple.
    let wire_key = crate::session::translated_session_key(&reverse_key, reverse_decision.nat);
    assert_ne!(
        wire_key, reverse_key,
        "fixture liveness: the wire tuple must DIFFER from the entry key, or \
         this cell exercises the primary-index path and proves nothing"
    );
    assert!(
        sessions.filter_revalidation_stale(&wire_key, LAN_IFINDEX),
        "the wire tuple must resolve THROUGH the alias index; a \
         primary-index-only probe finds nothing and reports the session fresh, \
         which is the defect this cell pins"
    );
    assert_eq!(
        sessions
            .stale_filter_revalidation_key(&wire_key, LAN_IFINDEX)
            .as_ref(),
        Some(&reverse_key),
        "the wire tuple must resolve to the entry's canonical key through the \
         reverse-translated alias index"
    );

    // The reply's own flow, as the poll path parses it off the wire.
    let flow = SessionFlow {
        src_ip: wire_key.src_ip,
        dst_ip: wire_key.dst_ip,
        forward_key: wire_key.clone(),
    };
    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &wire_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("the reply half must be revalidated through the alias index");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert_eq!(
        hit.revoked_key.as_ref(),
        Some(&reverse_key),
        "the revocation must name the CANONICAL key — a teardown handed the \
         translated tuple deletes nothing"
    );
    assert!(
        sessions.filter_revalidation_stale(&reverse_key, LAN_IFINDEX),
        "a DENY leaves the stamp stale by design (see \
         `a_deny_verdict_does_not_re_stamp_the_session_7212`); the re-stamp \
         landing on the CANONICAL key is pinned by the permitted sibling below"
    );
}

/// The permitted sibling of the cell above: a SNAT'd reply the filter still
/// allows is re-stamped through the alias and left alone, translation intact.
/// Without this row the alias cell would be satisfied by an implementation that
/// revoked every aliased reply.
#[test]
fn a_permitted_snat_reply_through_the_nat_alias_is_untouched_7212() {
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![deny_term("no-ssh", "22"), accept_term("pool", "40001")],
    );
    let reverse_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        src_port: 5201,
        dst_port: 12345,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mut reverse_decision = decision();
    reverse_decision.nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)));
    reverse_decision.nat.rewrite_dst_port = Some(40001);
    let mut reverse_metadata = metadata();
    reverse_metadata.is_reverse = true;

    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        reverse_key.clone(),
        reverse_decision,
        reverse_metadata,
        SessionOrigin::ReverseFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let wire_key = crate::session::translated_session_key(&reverse_key, reverse_decision.nat);
    let flow = SessionFlow {
        src_ip: wire_key.src_ip,
        dst_ip: wire_key.dst_ip,
        forward_key: wire_key.clone(),
    };

    assert!(
        evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &wire_key,
            &frame(),
            Some(&flow),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            0,
        )
        .0
        .is_none(),
        "a permitted reply must produce no verdict"
    );
    let lookup = sessions
        .lookup(&reverse_key, 2_000, 0)
        .expect("the permitted reply half must survive");
    assert_eq!(lookup.decision.nat.rewrite_dst_port, Some(40001));
    assert!(
        !sessions.filter_revalidation_stale(&reverse_key, LAN_IFINDEX),
        "an Accept verdict must re-stamp the aliased entry too"
    );
}

/// A NON-FIRST FRAGMENT of a PERMITTED flow must not revoke it.
///
/// `Filter::varies_per_packet_within_flow()` is not a complete purity gate:
/// `port_terms_match` reads `TermMatchExtra` too, and any term with a PORT
/// constraint fails to match when `(is_fragment && !l4_present)`. Evaluated
/// against the frame, the shape below skips its `web` permit on a fragment and
/// falls through to the catch-all `deny-rest` — revoking a session the operator
/// permits, off ONE fragment. Evaluated on the 5-tuple alone, `web` matches and
/// the session is kept.
///
/// The `deny-rest` term is what makes this distinguishing. Without a catch-all
/// behind the permit, a fragment would simply match no term and reach the
/// implicit Accept, and the cell would be green against both implementations.
#[test]
fn a_non_first_fragment_of_a_permitted_flow_does_not_revoke_it_7212() {
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![
            accept_term("web", "5201"),
            FirewallTermSnapshot {
                name: "deny-rest".into(),
                action: "discard".into(),
                syslog: false,
                reject_message_type: String::new(),
                ..Default::default()
            },
        ],
    );
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);
    let fragment = non_first_fragment_frame();
    // Fixture liveness: the frame really is a non-first fragment, so the
    // frame-derived extra really would suppress the port-constrained permit.
    let extra = crate::afxdp::frame::term_match_extra_from_frame(
        &fragment,
        meta(LAN_IFINDEX as u32, 0, false),
    );
    assert!(
        extra.is_fragment && !extra.l4_present,
        "fixture liveness: the frame must derive is_fragment && !l4_present, or \
         the port gate is never reached and this cell proves nothing"
    );

    assert!(
        evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &flow.forward_key,
            &fragment,
            Some(&flow),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            0,
        )
        .0
        .is_none(),
        "a fragment must not revoke a flow the filter permits on its 5-tuple"
    );
    assert!(
        !sessions.filter_revalidation_stale(&flow.forward_key, LAN_IFINDEX),
        "the permitted flow is still re-stamped"
    );
}

/// The control for the cell above: with the SAME fragment, a flow the filter
/// does NOT permit is still revoked. Evaluating on the 5-tuple must not turn
/// into "a fragment disables revalidation".
#[test]
fn a_non_first_fragment_still_revokes_a_denied_flow_7212() {
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![
            accept_term("web", "5201"),
            FirewallTermSnapshot {
                name: "deny-rest".into(),
                action: "discard".into(),
                syslog: false,
                reject_message_type: String::new(),
                ..Default::default()
            },
        ],
    );
    // Same filter, a flow on a port the permit does not cover.
    let flow = v4_flow(9999);
    let mut sessions = table_with_session(&flow, 7, None);
    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &non_first_fragment_frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("a denied flow must still be revoked when a fragment triggers it");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert_eq!(hit.revoked_key.as_ref(), Some(&flow.forward_key));
}

/// The shared TCP SYN frame with the IPv4 fragment-offset field set to a
/// NON-ZERO offset, which is what makes it a non-first fragment: no L4 header
/// lives at `l4_offset`, its bytes are payload.
fn non_first_fragment_frame() -> Vec<u8> {
    let mut frame = frame();
    // IPv4 flags+fragment-offset is bytes 6..8 of the IP header, and the IP
    // header starts at 14 (Ethernet II, untagged).
    frame[20] = 0x00;
    frame[21] = 0x01; // offset = 1 (8 bytes in), MF clear -> the LAST fragment
    frame
}

/// A DENY verdict does NOT re-stamp the session.
///
/// The caller revokes it, so in the normal case there is no entry left to
/// stamp. The case this pins is the abnormal one: if the teardown ever fails to
/// take, a stamped entry would say "already judged under the live generation"
/// and be FORWARDED for the rest of the generation under a filter that denies
/// it. Unstamped, the next packet re-derives the same DENY and drops — the same
/// failure, fail-closed instead of fail-open.
///
/// The helper is called directly here precisely because it does NOT perform the
/// teardown; that is what makes "the entry survived a DENY" reachable in a test
/// at all.
#[test]
fn a_deny_verdict_does_not_re_stamp_the_session_7212() {
    let forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, false, vec![deny_term("no-5201", "5201")]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("first packet: the session is newly denied");
    assert!(hit.revoked_key.is_some());
    assert!(
        sessions.filter_revalidation_stale(&flow.forward_key, LAN_IFINDEX),
        "a DENY must leave the stamp stale, so a teardown that did not take \
         cannot turn into a forwarded flow"
    );

    // Second packet on the surviving entry: the verdict is re-derived and it is
    // still a DENY, so the packet is dropped again rather than forwarded.
    let again = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("second packet: still denied, not forwarded under a stale-clean stamp");
    assert_eq!(again.eval.action, crate::filter::FilterAction::Discard);
    assert!(again.revoked_key.is_some());
}

/// #8114 item 1, ON #7212'S OWN FIXTURE. A route-lookup-affecting filter IS
/// revalidated now, and this is the case #7212 wrote down as the cost of
/// declining: the flow does NOT match the PBR term, so the walk reaches
/// `deny-5201` and the revocation was simply lost.
///
/// #7212 declined because the static verdict ran the NON-ROUTING walk, which
/// returns the default Accept the moment it matches a `routing-instance` term —
/// before that term's own action is examined — and could not tell "Accept
/// because nothing matched" from "Accept because it deferred". The verdict is
/// now COMPOSED the way the packet path composes it: ask the routing-instance
/// walk first, and fall back to the non-routing walk only when it reports that
/// no PBR term terminated. Here it reports exactly that (the matched
/// terminating term `deny-5201` carries no routing-instance), so the ordinary
/// static verdict applies and the session is revoked.
///
/// The cell KEEPS #7212's fixture-liveness assertions rather than starting
/// fresh: they are what stop this passing because the filter stopped being
/// route-lookup-affecting, or because the deny term stopped matching.
///
/// Fail-on-revert: restore `if filter.affects_route_lookup { return None; }` and
/// the revocation assertion reds.
#[test]
fn a_route_lookup_affecting_filter_is_revalidated_off_its_non_pbr_terms_8114() {
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![
            FirewallTermSnapshot {
                name: "pbr".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["9999".into()],
                routing_instance: "blue".into(),
                action: "accept".into(),
                syslog: false,
                reject_message_type: String::new(),
                ..Default::default()
            },
            deny_term("deny-5201", "5201"),
        ],
    );
    // Fixture liveness: the filter really is route-lookup-affecting, and the
    // deny term really does match this flow — so the decline is what produces
    // the `None`, not a non-matching filter.
    let filter =
        crate::filter::interface_input_filter(&forwarding.filter_state, LAN_IFINDEX, false)
            .expect("the filter is attached");
    assert!(
        filter.affects_route_lookup,
        "fixture liveness: without a routing-instance term the decline is never \
         reached and this cell proves nothing"
    );
    let flow = v4_flow(5201);
    assert_eq!(
        crate::filter::filter_ref_static_verdict(
            filter,
            flow.src_ip,
            flow.dst_ip,
            PROTO_TCP,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
            0,
            crate::filter::TermMatchExtra::default(),
        ),
        crate::filter::FilterAction::Discard,
        "fixture liveness: the deny term matches this flow, so the decline is \
         costing a revocation rather than being free"
    );

    let mut sessions = table_with_session(&flow, 7, None);
    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect(
        "a PBR term the flow does not match must not cost the revocation its \
         plain deny term earns",
    );
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert_eq!(
        hit.revoked_key.as_ref(),
        Some(&flow.forward_key),
        "the verdict came from the ordinary static walk, so it REVOKES the \
         session, not merely drops the packet"
    );
    assert_eq!(
        hit.log_source,
        crate::afxdp::event_emit::FilterLogSource::Input,
        "no routing-instance term produced this verdict, so the record must NOT \
         claim a PBR source"
    );
    assert!(
        sessions.filter_revalidation_stale(&flow.forward_key, LAN_IFINDEX),
        "a DENY must leave the stamp stale, so a teardown that did not take \
         cannot turn into a forwarded flow"
    );
}

/// The eviction key set covers all THREE identities the revoked flow is known
/// by. The aliased row is the one that matters: the flow cache is keyed by the
/// WIRE tuple, so a set built only from the table's canonical key and its
/// companion leaves an aliased SNAT reply's descriptor live.
#[test]
fn revoked_flow_cache_keys_cover_the_wire_alias_7212() {
    let canonical = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        src_port: 5201,
        dst_port: 12345,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mut nat = crate::nat::NatDecision::default();
    nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)));
    nat.rewrite_dst_port = Some(40001);
    let wire = crate::session::translated_session_key(&canonical, nat);
    assert_ne!(
        wire, canonical,
        "fixture liveness: the wire tuple must differ, or the alias row is not \
         being exercised"
    );

    let mut out = Vec::new();
    collect_revoked_flow_cache_keys(&wire, &canonical, nat, &mut out);
    assert!(out.contains(&canonical), "the table's key");
    assert!(
        out.contains(&crate::session::reverse_session_key(&canonical, nat)),
        "the companion the teardown also deletes"
    );
    assert!(
        out.contains(&wire),
        "the WIRE tuple the flow cache is keyed by — without it an aliased \
         reply keeps forwarding off a cached descriptor with no session"
    );
}

/// The non-aliased case emits no duplicate: when the packet's tuple IS the
/// canonical key, the wire entry is elided. Without this row the helper could
/// push unconditionally and the alias row above would still pass.
#[test]
fn revoked_flow_cache_keys_elide_the_duplicate_wire_key_7212() {
    let flow = v4_flow(5201);
    let mut out = Vec::new();
    collect_revoked_flow_cache_keys(
        &flow.forward_key,
        &flow.forward_key,
        crate::nat::NatDecision::default(),
        &mut out,
    );
    assert_eq!(
        out.iter().filter(|k| **k == flow.forward_key).count(),
        1,
        "an untranslated flow's key must appear exactly once"
    );
}

/// A session judged on interface A is NOT considered judged on interface B, at
/// the SAME generation.
///
/// The verdict is a function of the interface as well as the snapshot, and the
/// session key carries no ingress identity. A generation-only stamp reports the
/// session already judged when a same-direction packet arrives on B —
/// asymmetric routing, a zone spanning several members, a redundancy-group
/// change, two VLAN units on one trunk — and B's `then discard` is never
/// evaluated for the rest of that generation.
///
/// The generation is held FIXED across both packets, so the interface is the
/// only thing that can move the answer. Every other cell in this file uses ONE
/// ingress interface, which is exactly the fixture shape in which deleting the
/// ifindex from the stamp changes no outcome.
#[test]
fn a_verdict_on_one_interface_does_not_judge_another_7212() {
    // WAN unit `reth0.80` (ifindex 12) is the second interface; it exists in the
    // shared topology and is in a different zone, which is what makes two
    // different filters on it realistic.
    const IF_B: i32 = 12;
    let forwarding = forwarding_with_two_input_filters(
        LAN_IFINDEX,
        vec![accept_term("permit-web", "5201")],
        IF_B,
        vec![deny_term("deny-web", "5201")],
    );
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    // Packet 1 on A: permitted, and the session is stamped as judged on A.
    assert!(
        evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &flow.forward_key,
            &frame(),
            Some(&flow),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            0,
        )
        .0
        .is_none(),
        "A's filter permits this flow"
    );
    assert!(!sessions.filter_revalidation_stale(&flow.forward_key, LAN_IFINDEX));

    // Packet 2, SAME generation, same session, arriving on B. B denies it.
    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(IF_B as u32, 0, false),
        Some(TEST_WAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("B's filter must be evaluated — A's verdict says nothing about B");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert_eq!(hit.revoked_key.as_ref(), Some(&flow.forward_key));
}

// ---------------------------------------------------------------------------
// #8114 item 2 — a RESOLVED decision with no local session entry.
// ---------------------------------------------------------------------------

/// THE CASE. A packet whose forwarding decision RESOLVED but for which this
/// worker holds no local entry must still have the ingress interface's static
/// input filter applied to it.
///
/// Two production populations reach this, and neither is hypothetical:
///
/// * the #2120 TRANSIENT peer-synced hit — `should_keep_synced_hit_transient`
///   serves the packet from the shared map on an inactive owner without
///   installing locally. Bounded: `maybe_promote_synced_session` installs the
///   entry UNVALIDATED on a later packet.
/// * the reverse-NAT REPAIR whose install was refused at `max_sessions`
///   (`ResolvedFlowSessionDecision::install_failed`, threaded to the caller as
///   `flow_cache_install_failed`), which still returns its synthesized
///   decision. UNBOUNDED — it lasts as long as the session table is full, which
///   is precisely when an operator is most likely to be adding a deny.
///
/// Before #8114 the probe returned `Option<SessionKey>` and this collapsed onto
/// the same `None` as "the entry's verdict is already fresh", so the caller —
/// whose single production call site is `if let Some(..)` with NO else arm —
/// skipped the block and FORWARDED the packet under a filter that denies it.
///
/// What must NOT happen is equally load-bearing and is asserted below: no stamp
/// and no teardown. `revoked_key` is `None`, because there is no entry this
/// verdict may name — revoking on a resolved-but-unstored tuple would hand the
/// caller a key that names nothing, or worse, another session's.
#[test]
fn a_sessionless_resolved_decision_still_applies_a_static_deny_8114() {
    let forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, false, vec![deny_term("no-5201", "5201")]);
    let flow = v4_flow(5201);
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);

    // No install: this is the whole point. The table publishes a live
    // generation, so the ONLY thing that distinguishes this from the
    // established-session cells above is the absence of the entry.
    let (hit, already_counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    let hit = hit.expect(
        "a resolved decision with no local entry must still be judged by the \
         ingress filter — master forwarded it",
    );
    assert!(
        already_counted,
        "NoLocalEntry DENY must report its counted evaluator"
    );
    assert_eq!(
        hit.eval.action,
        crate::filter::FilterAction::Discard,
        "the deny must be applied to THIS packet"
    );
    assert_eq!(
        hit.revoked_key, None,
        "there is no entry to revoke; naming one would hand the caller a key \
         that names nothing"
    );
    assert!(
        sessions.lookup(&flow.forward_key, 2_000, 0).is_none(),
        "the sessionless path must not install an entry as a side effect"
    );
}

/// THE OVER-REACH CONTROL. Same sessionless shape, filter PERMITS the flow —
/// no verdict, so the packet forwards. The deny term is present and matches a
/// SIBLING port on the same interface, so the filter is genuinely one that can
/// deny; an all-accept filter would make this pass for the wrong reason.
///
/// Without this cell the one above is satisfied by "deny every sessionless
/// packet", which would black-hole the entire #2120 transient window and every
/// reverse-NAT repair on a full table.
#[test]
fn a_sessionless_resolved_decision_is_forwarded_when_permitted_8114() {
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![deny_term("no-ssh", "22"), accept_term("web", "5201")],
    );
    let flow = v4_flow(5201);
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);

    assert!(
        evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &flow.forward_key,
            &frame(),
            Some(&flow),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            0,
        )
        .0
        .is_none(),
        "a permitted sessionless packet must forward — no verdict, no counter, \
         no log"
    );
}

/// THE HOT-PATH GUARD, and the reason `Fresh` and `NoLocalEntry` had to become
/// distinguishable rather than "derive whenever the key does not resolve".
///
/// `Fresh` is the answer for every packet but one per session per (generation,
/// ingress) — i.e. the entire population the feature serves. It must stay a
/// single hash and a compare. A change that folded the new derivation into the
/// fresh case would turn every established hit on a filtered interface into a
/// static filter walk, and nothing else in the suite would notice: the verdict
/// would be identical.
///
/// The fixture puts the filter in DENY on the flow while the stamp is fresh —
/// unreachable in production (a fresh stamp under this generation means this
/// filter already accepted it) and exactly the state that separates "re-derive
/// when stale" from "re-derive when the filter denies".
#[test]
fn a_fresh_stamp_is_not_re_derived_by_the_8114_sessionless_arm_8114() {
    let forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, false, vec![deny_term("no-5201", "5201")]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));

    assert!(
        evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &flow.forward_key,
            &frame(),
            Some(&flow),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            0,
        )
        .0
        .is_none(),
        "a fresh stamp must cost a lookup and a compare, not a filter walk"
    );
    assert!(
        sessions.lookup(&flow.forward_key, 2_000, 0).is_some(),
        "and the session must be untouched"
    );
}

// ---------------------------------------------------------------------------
// #8114 item 1 — a matched `routing-instance` term's own terminal action.
// ---------------------------------------------------------------------------

/// A PBR term: `from { protocol tcp; destination-port <dport>; } then {
/// routing-instance blue; <action>; }`, with `count` so the "charged exactly
/// once" claim is measurable.
fn pbr_term(name: &str, dport: &str, action: &str) -> FirewallTermSnapshot {
    FirewallTermSnapshot {
        name: name.into(),
        protocols: vec!["tcp".into()],
        destination_ports: vec![dport.into()],
        routing_instance: "blue".into(),
        action: action.into(),
        count: "pbr-counter".into(),
        syslog: false,
        reject_message_type: String::new(),
        ..Default::default()
    }
}

/// THE CASE #8114 item 1 names. `then { routing-instance blue; discard; }` is a
/// DROP — #4392 established that, and `ingress_route_table_override` returns
/// `RouteOverride::Drop` for it on the session-MISS path. The revalidation must
/// reach the same verdict, and it could not before: the non-routing walk returns
/// the default Accept the moment it matches a routing-instance term, before that
/// term's own action is read.
///
/// Everything asserted here is a thing the old decline got wrong in a DIFFERENT
/// way, so no single sloppy fix satisfies them all: the action (was: no verdict
/// at all), the revocation (was: the session survived), the log source (a record
/// claiming `Input` for a term the miss path logs as `Pbr` is a mislabel an
/// operator correlates against), and the count (the verdict walk must be
/// side-effect free, so the packet is charged once by the replay, not twice).
///
/// Fail-on-revert: restore `if filter.affects_route_lookup { return None; }` and
/// the `.expect` reds.
#[test]
fn a_pbr_term_that_discards_revokes_the_session_8114() {
    use std::sync::atomic::Ordering;

    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![pbr_term("pbr-drop", "5201", "discard")],
    );
    let flow = v4_flow(5201);
    let filter =
        crate::filter::interface_input_filter(&forwarding.filter_state, LAN_IFINDEX, false)
            .expect("the filter is attached");
    assert!(
        filter.affects_route_lookup,
        "fixture liveness: without a routing-instance term this cell is about \
         nothing"
    );
    // The OLD verdict source still reads Accept for this flow — which is the
    // deferral, and the whole reason the composed verdict exists. Without this
    // the cell could pass against a filter whose plain terms happened to deny.
    assert_eq!(
        crate::filter::filter_ref_static_verdict(
            filter,
            flow.src_ip,
            flow.dst_ip,
            PROTO_TCP,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
            0,
            crate::filter::TermMatchExtra::default(),
        ),
        crate::filter::FilterAction::Accept,
        "fixture liveness: the non-routing walk DEFERS here, so a fix that only \
         consulted it would still forward this flow"
    );

    let mut sessions = table_with_session(&flow, 7, None);
    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("a PBR term that discards must produce a verdict, not a decline");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert_eq!(
        hit.revoked_key.as_ref(),
        Some(&flow.forward_key),
        "the filter now denies the FLOW, so the session is revoked, not merely \
         this packet dropped"
    );
    assert_eq!(
        hit.log_source,
        crate::afxdp::event_emit::FilterLogSource::Pbr,
        "the verdict came from a routing-instance term; the session-MISS path \
         logs that term as Pbr and the two must not label it differently"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.packets.load(Ordering::Relaxed),
        1,
        "charged EXACTLY once: the verdict walk is side-effect free and the \
         counted replay runs only on the DENY arm. Two means the verdict walk \
         counted too; zero means the replay did not run"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// THE PERMIT CONTROL, and the scope statement. A PLAIN `then { routing-instance
/// blue; }` term is a permit that changes the route table, so it must NOT revoke
/// — `ingress_route_table_override` applies the override and forwards.
///
/// Without this cell "revoke whenever a PBR term matches" satisfies the cell
/// The current-generation control for #10467: a permitted PBR session keeps
/// #8114's no-flap behavior. A separate stale-generation cell below covers a
/// newly appearing/different steer, where the hit must not keep MAIN.
#[test]
fn a_plain_pbr_term_does_not_revoke_the_session_8114() {
    use std::sync::atomic::Ordering;

    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![pbr_term("pbr-route", "5201", "accept")],
    );
    let flow = v4_flow(5201);
    let filter =
        crate::filter::interface_input_filter(&forwarding.filter_state, LAN_IFINDEX, false)
            .expect("the filter is attached");
    // Current-generation control: #8114's permitted PBR session remains
    // established without per-hit route churn.
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));

    assert!(
        evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &flow.forward_key,
            &frame(),
            Some(&flow),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            0,
        )
        .0
        .is_none(),
        "a routing-instance term with no drop action PERMITS the flow; revoking \
         here tears down every deliberately VRF-routed session"
    );
    assert_eq!(
        filter.terms[0].counter.packets.load(Ordering::Relaxed),
        0,
        "and the verdict walk must be side-effect free — a permitted \
         revalidation charges nothing, exactly as the non-PBR path does"
    );
    assert!(
        sessions.lookup(&flow.forward_key, 2_000, 0).is_some(),
        "the session survives"
    );
}

/// A stale hit whose newly matching PBR term points at an empty VRF must
/// re-resolve in that VRF, not continue with the cached MAIN route. The poll
/// caller turns this route-transition result into a pair teardown/discard, so
/// `NoRoute` here is the fail-closed route proof rather than a MAIN fallback.
#[test]
fn a_stale_pbr_steer_to_empty_vrf_does_not_keep_main_10467() {
    let forwarding = forwarding_with_empty_blue_pbr();
    let flow = v4_flow(5201);
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        decision(),
        false,
    )
    .expect("the stale PBR term must produce a route-transition result");
    assert_eq!(route.canonical_key, flow.forward_key);
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::NoRoute,
        "the explicit blue table is empty for this destination; resolving MAIN \
         would preserve the pre-fix forwarding leak"
    );
}

/// A session hit whose PBR target is Juniper's literal `default` remains in
/// the global table and keeps the same cached route, rather than revalidating
/// against a synthetic `default.inet.0` table.
#[test]
fn pbr_default_alias_hit_preserves_main_table_session_11308() {
    let mut term = pbr_term("pbr-default", "5201", "accept");
    term.routing_instance = "default".into();
    let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![term]);
    let flow = v4_flow(5201);
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        decision(),
        false,
    );
    assert!(
        route.is_none(),
        "the explicit default alias must resolve to the existing main-table \
         route; a synthetic default.inet.0 lookup would produce a transition"
    );
}

/// A Fresh HIT still evaluates per-packet PBR predicates against the current
/// frame. The old `varies_per_packet_within_flow()` early return silently kept
/// the cached MAIN identity and left route-changing terms unenforced.
#[test]
fn a_per_packet_pbr_route_is_revalidated_from_the_hit_frame_10467() {
    let mut term = pbr_term("pbr-syn", "5201", "accept");
    term.tcp_flags = Some(crate::tcp_flags::TCP_SYN);
    let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![term]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);
    sessions.mark_filter_revalidated(&flow.forward_key, LAN_IFINDEX);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let mut hit_meta = meta(LAN_IFINDEX as u32, 0, false);
    // The shim-stamped TCP flags are authoritative for the frame-derived
    // matcher extra; the builder deliberately does not trust payload bytes.
    hit_meta.tcp_flags = crate::tcp_flags::TCP_SYN;

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        hit_meta,
        Some(TEST_LAN_ZONE_ID),
        decision(),
        false,
    )
    .expect("a matching per-packet PBR term must revalidate the fresh hit");
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::NoRoute,
        "the test table is intentionally empty; retaining cached MAIN would \
         incorrectly avoid the route-transition result"
    );
}

/// A FRESH NAT-alias HIT still resolves to the canonical reverse entry, but a
/// reply-ingress PBR match must steer rather than tear down that entry. The
/// old #10467 test pinned the bug by expecting the reverse companion to be
/// revoked whenever its forward-stamped native identity differed from the
/// arrival's PBR identity.
#[test]
fn a_fresh_per_packet_pbr_nat_alias_hit_steers_reverse_without_revoking_11324() {
    let forwarding = forwarding_with_empty_blue_per_packet_pbr();
    let reverse_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        src_port: 5201,
        dst_port: 12345,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mut reverse_decision = decision();
    reverse_decision.nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)));
    reverse_decision.nat.rewrite_dst_port = Some(5201);
    let mut reverse_metadata = metadata();
    reverse_metadata.is_reverse = true;

    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        reverse_key.clone(),
        reverse_decision,
        reverse_metadata,
        SessionOrigin::ReverseFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let wire_key = crate::session::translated_session_key(&reverse_key, reverse_decision.nat);
    assert_ne!(
        wire_key, reverse_key,
        "fixture liveness: the wire tuple must differ from the canonical key"
    );
    let flow = SessionFlow {
        src_ip: wire_key.src_ip,
        dst_ip: wire_key.dst_ip,
        forward_key: wire_key.clone(),
    };
    sessions.mark_filter_revalidated(&reverse_key, LAN_IFINDEX);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let mut hit_meta = meta(LAN_IFINDEX as u32, 0, false);
    hit_meta.tcp_flags = crate::tcp_flags::TCP_SYN;

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &wire_key,
        &flow,
        &frame(),
        hit_meta,
        Some(TEST_LAN_ZONE_ID),
        reverse_decision,
        true,
    )
    .expect("a matching reverse PBR term must steer the reply");
    assert!(route.revoked_key.is_none());
    assert!(route.steer_only);
    assert_eq!(
        (route.install_table_domain, route.install_table_check),
        crate::session::install_table_identity("blue")
    );
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::NoRoute,
        "the empty blue table must win over the cached MAIN route"
    );
    assert!(
        sessions.lookup(&reverse_key, 2_000, 0).is_some(),
        "the reply steer must preserve the reverse companion"
    );
    assert!(sessions.update_reverse_route_on_filter_hit(
        &reverse_key,
        LAN_IFINDEX,
        route.resolution,
        route.install_table_domain,
        route.install_table_check,
    ));
    let updated = sessions
        .lookup(&reverse_key, 2_000, 0)
        .expect("the reverse companion remains installed");
    assert_eq!(updated.decision.resolution, route.resolution);
    assert_eq!(
        (
            updated.decision.install_table_domain,
            updated.decision.install_table_check
        ),
        crate::session::install_table_identity("blue")
    );
    assert!(
        !sessions.filter_revalidation_stale(&reverse_key, LAN_IFINDEX),
        "the updated steer is stamped for this ingress and generation"
    );
}

/// A PBR packet with no local session entry is a packet derivation, not a
/// revocation: the route transition still fails closed, but there is no
/// canonical entry to clear or tear down.
#[test]
fn a_per_packet_pbr_no_local_entry_derives_without_revocation_10467() {
    let forwarding = forwarding_with_empty_blue_per_packet_pbr();
    let flow = v4_flow(5201);
    let sessions = SessionTable::new();
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let mut hit_meta = meta(LAN_IFINDEX as u32, 0, false);
    hit_meta.tcp_flags = crate::tcp_flags::TCP_SYN;

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        hit_meta,
        Some(TEST_LAN_ZONE_ID),
        decision(),
        false,
    )
    .expect("a matching PBR packet must derive its empty-VRF route");
    assert!(route.revoked_key.is_none());
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::NoRoute
    );
}

/// A sessionless packet with a route-affecting filter but no matching PBR term
/// keeps the native MAIN identity; the route revalidator must not turn that
/// ordinary nonmatch into a synthetic discard.
#[test]
fn a_per_packet_pbr_no_local_nonmatch_keeps_default_route_10467() {
    let forwarding = forwarding_with_empty_blue_per_packet_pbr();
    let flow = v4_flow(5202);
    let sessions = SessionTable::new();
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let mut hit_meta = meta(LAN_IFINDEX as u32, 0, false);
    hit_meta.tcp_flags = crate::tcp_flags::TCP_SYN;

    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &flow.forward_key,
            &flow,
            &frame(),
            hit_meta,
            Some(TEST_LAN_ZONE_ID),
            decision(),
            false,
        )
        .is_none(),
        "a nonmatching sessionless packet must keep native MAIN route handling"
    );
}

/// A keyed-GRE/L3-only flow carries (0,0) synthetic ports. The HIT evaluator
/// must set `ports_unknown` exactly as the MISS evaluator does, so a port
/// constrained PBR term (including a negated/except form) cannot spuriously
/// steer the session.
#[test]
fn a_zero_port_pbr_term_is_not_selected_on_a_hit_9894() {
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![pbr_term("pbr-port-zero", "0", "accept")],
    );
    let mut flow = v4_flow(0);
    flow.forward_key.src_port = 0;
    flow.forward_key.dst_port = 0;
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &flow.forward_key,
            &flow,
            &frame(),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            decision(),
            false,
        )
        .is_none(),
        "synthetic (0,0) ports must not match a port-constrained PBR term"
    );
}

/// A stale hit on an unchanged native RI keeps #10312's table identity. The
/// route revalidation must not treat "no PBR term" as an implicit MAIN switch.
#[test]
fn a_stale_native_ri_session_keeps_its_table_10312() {
    let forwarding = forwarding_with_native_blue_ri();
    let flow = v4_flow(5201);
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let (domain, check) = crate::session::install_table_identity("blue");
    let mut native_decision = decision();
    native_decision.install_table_domain = domain;
    native_decision.install_table_check = check;

    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &flow.forward_key,
            &flow,
            &frame(),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            native_decision,
            false,
        )
        .is_none(),
        "an unchanged native RI must not be torn down on a generation bump"
    );
}
/// A reverse companion keeps the native identity of its FORWARD ingress.
/// The reply below arrives on the MAIN/WAN interface although the admitted
/// forward flow came from a blue-member interface; deriving the desired
/// identity from this packet's ingress used to revoke the companion on every
/// reply (#10312/#10467 interaction).
#[test]
fn a_cross_domain_reverse_hit_keeps_the_forward_stamped_native_identity_11324() {
    let forwarding = forwarding_with_native_blue_ri();
    let (domain, check) = crate::session::install_table_identity("blue");
    let forward = v4_flow(5201);
    let reply = SessionFlow {
        src_ip: forward.dst_ip,
        dst_ip: forward.src_ip,
        forward_key: SessionKey {
            src_ip: forward.dst_ip,
            dst_ip: forward.src_ip,
            src_port: forward.forward_key.dst_port,
            dst_port: forward.forward_key.src_port,
            routing_domain: 0,
            ..forward.forward_key.clone()
        },
    };
    let mut reverse_key = reply.forward_key.clone();
    reverse_key.routing_domain = domain;
    let mut reverse_metadata = metadata();
    reverse_metadata.is_reverse = true;
    let mut reverse_decision = decision();
    reverse_decision.install_table_domain = domain;
    reverse_decision.install_table_check = check;
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        reverse_key.clone(),
        reverse_decision,
        reverse_metadata,
        SessionOrigin::ReverseFlow,
        1_000,
        PROTO_TCP,
        0,
    ));

    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &std::sync::Arc::new(ShardedNeighborMap::new()),
            &sessions,
            &reverse_key,
            &reply,
            &frame(),
            meta(12, 0, false),
            Some(TEST_WAN_ZONE_ID),
            reverse_decision,
            true,
        )
        .is_none(),
        "the reply's MAIN ingress must not replace the forward-stamped blue identity"
    );
    assert!(
        sessions.lookup(&reverse_key, 2_000, 0).is_some(),
        "a stable cross-domain reverse companion must remain installed"
    );
}

/// A `then { routing-instance blue; reject; }` term is the other half of #4392's
/// DROP set, and `enqueue_filter_reject_reply` keys on `FilterAction::Reject`,
/// so a fix that collapsed both onto `Discard` would silently stop sending the
/// RST/ICMP the operator asked for.
#[test]
fn a_pbr_term_that_rejects_keeps_its_reject_action_8114() {
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![pbr_term("pbr-reject", "5201", "reject")],
    );
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);

    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("a PBR term that rejects must produce a verdict");
    assert!(
        matches!(hit.eval.action, crate::filter::FilterAction::Reject(_)),
        "the term's REJECT must survive as a Reject — the caller keys the \
         RST/ICMP reply on it, so collapsing it to Discard silently drops the \
         reply. got {:?}",
        hit.eval.action
    );
    assert_eq!(hit.revoked_key.as_ref(), Some(&flow.forward_key));
}

/// #10630: GRE underlay on the shared LAN/WAN topology: endpoint id 824 on
/// gr-0/0/0.0 (logical ifindex 77), v4 outer 172.16.80.8 -> 203.0.113.9
/// resolving via reth0.80 in inet.0 (mirrors
/// `tests_support::gre_to_self_snapshot`, which composes onto `nat_snapshot`
/// instead of `policy_deny_snapshot`).
fn push_gre_underlay_10630(snapshot: &mut crate::protocol::snapshot::ConfigSnapshot) {
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "gr-0/0/0.0".into(),
        zone: "wan".into(),
        linux_name: "gr-0-0-0".into(),
        ifindex: 77,
        tunnel: true,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.255.0.1/30".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot
        .tunnel_endpoints
        .push(crate::protocol::snapshot::TunnelEndpointSnapshot {
            id: 824,
            interface: "gr-0/0/0.0".into(),
            linux_name: "gr-0-0-0".into(),
            ifindex: 77,
            zone: "wan".into(),
            mode: "gre".into(),
            outer_family: "inet".into(),
            source: "172.16.80.8".into(),
            destination: "203.0.113.9".into(),
            transport_table: "inet.0".into(),
            ttl: 64,
            ..Default::default()
        });
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
            cluster_terminal: false,
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "203.0.113.0/24".into(),
        next_hop_weights: vec![],
        next_hops: vec!["172.16.80.1@reth0.80".into()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    snapshot.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-0.80".into(),
        ifindex: 12,
        family: "inet".into(),
        ip: "172.16.80.1".into(),
        mac: "00:11:22:33:44:55".into(),
        state: "reachable".into(),
        router: true,
        link_local: false,
    });
}

/// #10630: a SECOND GRE endpoint (id 825) on gr-0/0/0.1 (logical ifindex
/// 78) sharing endpoint 824's outer transport, so a retarget can move a
/// flow from one tunnel to another without touching the underlay.
fn push_second_gre_10630(snapshot: &mut crate::protocol::snapshot::ConfigSnapshot) {
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "gr-0/0/0.1".into(),
        zone: "wan".into(),
        linux_name: "gr-0-0-1".into(),
        ifindex: 78,
        tunnel: true,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.255.0.5/30".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot
        .tunnel_endpoints
        .push(crate::protocol::snapshot::TunnelEndpointSnapshot {
            id: 825,
            interface: "gr-0/0/0.1".into(),
            linux_name: "gr-0-0-1".into(),
            ifindex: 78,
            zone: "wan".into(),
            mode: "gre".into(),
            outer_family: "inet".into(),
            source: "172.16.80.8".into(),
            destination: "203.0.113.9".into(),
            key: 1,
            transport_table: "inet.0".into(),
            ttl: 64,
            ..Default::default()
        });
}

/// #10630 steady state: live PBR steers tcp/5201 into blue, and blue.inet.0
/// routes the flow destination via tunnel 824 — a state the miss path could
/// have installed (unlike the empty-blue fixture, whose table cannot
/// reproduce its tunneled decision).
fn forwarding_with_blue_pbr_tunnel_10630() -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    snapshot.forwarding_tables.push("blue.inet.0".into());
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![pbr_term("pbr-route", "5201", "accept")],
        ..Default::default()
    }];
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "blue0".into(),
        zone: "lan".into(),
        routing_instance: "blue".into(),
        linux_name: "blue0".into(),
        ifindex: 101,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.250.0.1/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    push_gre_underlay_10630(&mut snapshot);
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
            cluster_terminal: false,
        table: "blue.inet.0".into(),
        family: "inet".into(),
        destination: "172.16.80.0/24".into(),
        next_hop_weights: vec![],
        next_hops: vec!["@gr-0/0/0.0".into()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    build_forwarding_state(&snapshot)
}

/// #10630 retarget target: live PBR steers tcp/5201 into green, and
/// green.inet.0 routes the flow destination NATIVELY via the WAN gateway —
/// the Accept->Accept move a stale tunneled blue decision must follow.
fn forwarding_with_green_pbr_native_10630() -> ForwardingState {
    let mut term = pbr_term("pbr-route", "5201", "accept");
    term.routing_instance = "green".into();
    let mut snapshot = policy_deny_snapshot();
    snapshot.forwarding_tables.push("green.inet.0".into());
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![term],
        ..Default::default()
    }];
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "green0".into(),
        zone: "lan".into(),
        routing_instance: "green".into(),
        linux_name: "green0".into(),
        ifindex: 102,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.251.0.1/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
            cluster_terminal: false,
        table: "green.inet.0".into(),
        family: "inet".into(),
        destination: "172.16.80.0/24".into(),
        next_hop_weights: vec![],
        next_hops: vec!["172.16.80.1@reth0.80".into()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    snapshot.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-0.80".into(),
        ifindex: 12,
        family: "inet".into(),
        ip: "172.16.80.1".into(),
        mac: "00:11:22:33:44:55".into(),
        state: "reachable".into(),
        router: true,
        link_local: false,
    });
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    build_forwarding_state(&snapshot)
}

/// #10630 tunnel-to-tunnel retarget target: live PBR steers tcp/5201 into
/// green, and green.inet.0 routes the flow destination via tunnel 825.
fn forwarding_with_green_pbr_tunnel_10630() -> ForwardingState {
    let mut term = pbr_term("pbr-route", "5201", "accept");
    term.routing_instance = "green".into();
    let mut snapshot = policy_deny_snapshot();
    snapshot.forwarding_tables.push("green.inet.0".into());
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![term],
        ..Default::default()
    }];
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "green0".into(),
        zone: "lan".into(),
        routing_instance: "green".into(),
        linux_name: "green0".into(),
        ifindex: 102,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.251.0.1/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    push_gre_underlay_10630(&mut snapshot);
    push_second_gre_10630(&mut snapshot);
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
            cluster_terminal: false,
        table: "green.inet.0".into(),
        family: "inet".into(),
        destination: "172.16.80.0/24".into(),
        next_hop_weights: vec![],
        next_hops: vec!["@gr-0/0/0.1".into()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0, next_table_route: false });
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    build_forwarding_state(&snapshot)
}

/// #10630 (migrated #10605 pin): a STEADY-STATE tunneled PBR steer stays
/// pinned — the live table still resolves the destination via the stored
/// tunnel endpoint, so the hit produces no route-transition result.
///
/// Migration note: the #10605 pin used the empty-blue fixture, whose table
/// CANNOT reproduce its tunneled decision — under #10630 semantics that
/// state is a route deletion and MUST revoke (pinned by
/// `a_tunneled_pbr_steer_whose_table_lost_its_route_revokes_10630`), so the
/// pin moved to this truthful steady-state fixture. Green on both sides of
/// the fix by design: it guards the #10605 second-packet blackhole, not the
/// #10630 retarget.
#[test]
fn a_steady_state_tunneled_pbr_steer_stays_pinned_10630() {
    let forwarding = forwarding_with_blue_pbr_tunnel_10630();
    let flow = v4_flow(5201);
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    // Fixture liveness: the blue table really resolves this destination via
    // tunnel 824 as a ForwardCandidate — without this the None below could
    // pass on a dead-underlay NoRoute that merely carries the same id.
    let fresh = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        flow.dst_ip,
        Some("blue.inet.0"),
    )
    .resolution;
    assert_eq!(
        fresh.tunnel_endpoint_id, 824,
        "fixture liveness: blue.inet.0 must resolve the flow via tunnel 824"
    );
    assert_eq!(
        fresh.disposition,
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        "fixture liveness: the steady-state tunnel resolution must be live"
    );
    let mut tunneled = decision();
    tunneled.resolution.tunnel_endpoint_id = 824;
    // #10793: the stored miss-time egress is the tunnel netdev (gr-0/0/0.0 = 77),
    // not the native WAN ifindex — the egress-identity check needs truth here.
    tunneled.resolution.egress_ifindex = 77;

    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &flow.forward_key,
            &flow,
            &frame(),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            tunneled,
            false,
        )
        .is_none(),
        "a tunneled decision whose live table still resolves the same tunnel \
         endpoint must produce NO route-transition result"
    );
}
/// #10630: a tunneled PBR steer whose table LOST its route revokes — the
/// live blue table no longer resolves the destination at all, so the stored
/// tunnel-824 decision is stale and the hit must produce a route-transition
/// result carrying the fresh NoRoute.
///
/// Fail-on-revert: the #10605 exemption forces desired=(0,0)==installed for
/// tunneled decisions, so this `.expect` reds without the fix.
#[test]
fn a_tunneled_pbr_steer_whose_table_lost_its_route_revokes_10630() {
    let forwarding = forwarding_with_empty_blue_pbr();
    let flow = v4_flow(5201);
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    // Fixture liveness: blue.inet.0 really has no route to the destination —
    // without this the revoke below could pass on a misbuilt fixture.
    let fresh = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        flow.dst_ip,
        Some("blue.inet.0"),
    )
    .resolution;
    assert_eq!(
        fresh.disposition,
        ForwardingDisposition::NoRoute,
        "fixture liveness: blue.inet.0 must have no route to the flow destination"
    );
    let mut tunneled = decision();
    tunneled.resolution.tunnel_endpoint_id = 824;
    // #10793: the stored miss-time egress is the tunnel netdev (gr-0/0/0.0 = 77),
    // not the native WAN ifindex — the egress-identity check needs truth here.
    tunneled.resolution.egress_ifindex = 77;

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        tunneled,
        false,
    )
    .expect("a tunneled steer whose table lost its route must revoke");
    assert_eq!(route.canonical_key, flow.forward_key);
    assert_eq!(route.revoked_key.as_ref(), Some(&flow.forward_key));
    assert_eq!(
        route.resolution.disposition,
        ForwardingDisposition::NoRoute,
        "the revocation must carry the fresh NoRoute, not the stale tunnel"
    );
}

/// #10630: the core Accept->Accept retarget — live PBR now steers tcp/5201
/// into green, and green.inet.0 routes the destination NATIVELY, so the
/// stored tunnel-824 blue decision must revoke onto the native resolution.
///
/// Fail-on-revert: both steers are Accept, so the ordinary evaluator offers
/// no backstop and the #10605 (0,0) exemption pins the stale tunnel.
#[test]
fn a_tunneled_pbr_steer_retargeted_to_native_revokes_10630() {
    let forwarding = forwarding_with_green_pbr_native_10630();
    let flow = v4_flow(5201);
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    // Fixture liveness: green.inet.0 really resolves this destination
    // natively as a ForwardCandidate — without this the id-0 assert below
    // could pass on a dead fixture rather than a genuine retarget.
    let fresh = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        flow.dst_ip,
        Some("green.inet.0"),
    )
    .resolution;
    assert_eq!(
        fresh.tunnel_endpoint_id, 0,
        "fixture liveness: green.inet.0 must resolve the flow natively"
    );
    assert_eq!(
        fresh.disposition,
        ForwardingDisposition::ForwardCandidate,
        "fixture liveness: the retargeted native resolution must be live"
    );
    let mut tunneled = decision();
    tunneled.resolution.tunnel_endpoint_id = 824;
    // #10793: the stored miss-time egress is the tunnel netdev (gr-0/0/0.0 = 77),
    // not the native WAN ifindex — the egress-identity check needs truth here.
    tunneled.resolution.egress_ifindex = 77;

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        tunneled,
        false,
    )
    .expect("a tunnel->native Accept->Accept retarget must revoke");
    assert_eq!(route.canonical_key, flow.forward_key);
    assert_eq!(route.revoked_key.as_ref(), Some(&flow.forward_key));
    assert_eq!(
        route.resolution.tunnel_endpoint_id, 0,
        "the revocation must carry the fresh native resolution, not tunnel 824"
    );
    assert_eq!(
        route.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "the revocation must carry the live native disposition"
    );
}

/// #10630: tunnel-to-tunnel Accept->Accept retarget — live PBR steers
/// tcp/5201 into green and green.inet.0 routes via tunnel 825, so the
/// stored tunnel-824 decision must revoke onto endpoint 825.
///
/// Fail-on-revert: same (0,0)==(0,0) pin as the native retarget — the
/// exemption cannot tell same-tunnel from different-tunnel.
#[test]
fn a_tunneled_pbr_steer_retargeted_to_a_different_tunnel_revokes_10630() {
    let forwarding = forwarding_with_green_pbr_tunnel_10630();
    let flow = v4_flow(5201);
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    // Fixture liveness: green.inet.0 really resolves this destination via
    // tunnel 825 as a ForwardCandidate.
    let fresh = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        flow.dst_ip,
        Some("green.inet.0"),
    )
    .resolution;
    assert_eq!(
        fresh.tunnel_endpoint_id, 825,
        "fixture liveness: green.inet.0 must resolve the flow via tunnel 825"
    );
    assert_eq!(
        fresh.disposition,
        ForwardingDisposition::ForwardCandidate,
        "fixture liveness: the retargeted tunnel resolution must be live"
    );
    let mut tunneled = decision();
    tunneled.resolution.tunnel_endpoint_id = 824;
    // #10793: the stored miss-time egress is the tunnel netdev (gr-0/0/0.0 = 77),
    // not the native WAN ifindex — the egress-identity check needs truth here.
    tunneled.resolution.egress_ifindex = 77;

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        tunneled,
        false,
    )
    .expect("a tunnel-824->tunnel-825 retarget must revoke");
    assert_eq!(route.canonical_key, flow.forward_key);
    assert_eq!(route.revoked_key.as_ref(), Some(&flow.forward_key));
    assert_eq!(
        route.resolution.tunnel_endpoint_id, 825,
        "the revocation must carry tunnel 825, not the stale 824"
    );
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        "carrying the live 825 disposition (mirrors the native cell)"
    );
}

/// #10630: PBR-term removal under a tunneled flow revokes — with no PBR
/// term the hit falls back to the native (MAIN) table, which resolves
/// nothing like the stored tunnel-824 decision. There is deliberately no
/// identity fast-path for this: installed (0,0) equals desired (0,0), and
/// pinning on that equality is exactly the #10605-exemption staleness.
///
/// Fail-on-revert: (0,0)==(0,0)->None under the exemption.
#[test]
fn a_tunneled_pbr_steer_whose_pbr_term_was_removed_revokes_10630() {
    let mut snap = policy_deny_snapshot();
    // Resolve the egress neighbor so MAIN yields a live ForwardCandidate —
    // a MissingNeighbor would still revoke, but for a less exact reason.
    snap.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-0.80".into(),
        ifindex: 12,
        family: "inet".into(),
        ip: "172.16.80.200".into(),
        mac: "00:11:22:33:44:66".into(),
        state: "reachable".into(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    let forwarding = build_forwarding_state(&snap);
    let flow = v4_flow(5201);
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    // Fixture liveness: MAIN really resolves this destination natively (id
    // 0) — without this the revoke below could pass on a MAIN NoRoute that
    // merely differs from 824 for the wrong reason.
    let fresh = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        flow.dst_ip,
        None,
    )
    .resolution;
    assert_eq!(
        fresh.tunnel_endpoint_id, 0,
        "fixture liveness: MAIN must resolve the flow natively, not via a tunnel"
    );
    assert_eq!(
        fresh.disposition,
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        "fixture liveness: MAIN must resolve FORWARDABLE — an id-0 NoRoute \
         would revoke for the wrong reason (route loss, not term removal)"
    );
    let mut tunneled = decision();
    tunneled.resolution.tunnel_endpoint_id = 824;
    // #10793: the stored miss-time egress is the tunnel netdev (gr-0/0/0.0 = 77),
    // not the native WAN ifindex — the egress-identity check needs truth here.
    tunneled.resolution.egress_ifindex = 77;

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        tunneled,
        false,
    )
    .expect("removing the PBR term under a tunneled flow must revoke");
    assert_eq!(route.canonical_key, flow.forward_key);
    assert_eq!(route.revoked_key.as_ref(), Some(&flow.forward_key));
    assert_eq!(
        route.resolution.tunnel_endpoint_id, 0,
        "the revocation must carry the fresh MAIN-native resolution"
    );
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        "carrying the forwardable MAIN disposition, not a NoRoute"
    );
}

/// #10630: a tunneled flow whose native fallback is UNRESOLVABLE revokes
/// fail-closed. No PBR term matches (native fallback), and the flow's
/// routing domain names no install table — the terminal state, not MAIN —
/// so the hit carries a NoRoute without consulting the tunnel table at
/// all. The #10312 native-RI comment demands this parity with the miss
/// path; this cell pins the tunneled half of it.
#[test]
fn a_tunneled_steer_with_unresolvable_native_fallback_revokes_10630() {
    let forwarding = build_forwarding_state(&policy_deny_snapshot());
    let mut flow = v4_flow(5201);
    // Domain 99 names no install table row: the native fallback is
    // unresolvable by construction, not by accident of fixture routes.
    flow.forward_key.routing_domain = 99;
    assert!(
        !forwarding.install_tables.contains_key(&99),
        "fixture premise: domain 99 must have no install table"
    );
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let mut tunneled = decision();
    tunneled.resolution.tunnel_endpoint_id = 824;
    tunneled.resolution.egress_ifindex = 77;

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        tunneled,
        false,
    )
    .expect("an unresolvable native fallback under a tunneled flow must revoke");
    assert_eq!(route.canonical_key, flow.forward_key);
    assert_eq!(route.revoked_key.as_ref(), Some(&flow.forward_key));
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::NoRoute,
        "the revocation must carry the terminal NoRoute, never a tunnel pin"
    );
    assert_eq!(
        route.resolution.tunnel_endpoint_id, 0,
        "with no tunnel identity surviving the terminal fallback"
    );
}

/// #10630: the `tunneled_hit_stays_pinned` truth table, pinned directly —
/// the endpoint id is the egress identity, and the fresh disposition must
/// be forwardable (a dead-underlay NoRoute still carries the endpoint id,
/// so the id alone cannot pin).
#[test]
fn tunneled_hit_stays_pinned_truth_table_10630() {
    use ForwardingDisposition::*;
    let res = |id: u16, disposition: ForwardingDisposition, egress: i32| ForwardingResolution {
        disposition,
        local_ifindex: 0,
        egress_ifindex: egress,
        tx_ifindex: 12,
        tunnel_endpoint_id: id,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    // Steady egress is the tunnel netdev on both sides (77); rows that vary
    // it pin the #10793 egress-identity arm.
    let cases = [
        // (stored, fresh, pinned, why)
        (
            res(824, ForwardCandidate, 77),
            res(824, ForwardCandidate, 77),
            true,
            "steady state pins",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(824, MissingNeighbor, 77),
            true,
            "transient outer ARP/NDP pins",
        ),
        (
            res(824, MissingNeighbor, 77),
            res(824, ForwardCandidate, 77),
            true,
            "ARP resolution heals without teardown",
        ),
        (
            res(824, MissingNeighbor, 77),
            res(824, MissingNeighbor, 77),
            true,
            "unresolved outer still pins",
        ),
        (
            res(824, LocalDelivery, 77),
            res(824, LocalDelivery, 77),
            true,
            "symmetric served-local pins",
        ),
        // The REAL served-local shape: fresh local arms hard-stamp id 0, so
        // a same-id-only row would be green-but-vacuous. Local pins local
        // regardless of id — the id is meaningless on a LocalDelivery.
        (
            res(824, LocalDelivery, 77),
            res(0, LocalDelivery, 12),
            true,
            "served-local pins across the id-0 fresh stamp",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(824, LocalDelivery, 77),
            false,
            "asymmetric local must not pin",
        ),
        (
            res(824, LocalDelivery, 77),
            res(824, ForwardCandidate, 77),
            false,
            "asymmetric local must not pin",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(824, NoRoute, 77),
            false,
            "dead underlay carries the id but must revoke",
        ),
        // Healing is the one stored-NoRoute shape that pins: the underlay is
        // live again and the hit path re-resolves the outer per packet, so
        // tearing down would churn for no behavior gain (native parity).
        (
            res(824, NoRoute, 77),
            res(824, ForwardCandidate, 77),
            true,
            "dead-underlay healing pins without teardown",
        ),
        (
            res(824, NoRoute, 77),
            res(824, NoRoute, 77),
            false,
            "a still-dead underlay keeps revoking",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(825, ForwardCandidate, 78),
            false,
            "tunnel retarget revokes",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(0, ForwardCandidate, 12),
            false,
            "tunnel->native revokes",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(0, NoRoute, 0),
            false,
            "route loss revokes",
        ),
        // #10793: same id, re-homed egress — a temporally re-owned id, not a
        // steady state. Either side unnamed (0) skips the check (#1873 arm).
        (
            res(824, ForwardCandidate, 77),
            res(824, ForwardCandidate, 79),
            false,
            "same-id re-homing revokes",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(824, ForwardCandidate, 0),
            true,
            "unnamed fresh egress skips the check",
        ),
        (
            res(824, ForwardCandidate, 0),
            res(824, ForwardCandidate, 77),
            true,
            "unnamed stored egress skips the check",
        ),
        // Default-revoke: unlisted fresh dispositions fail closed.
        (
            res(824, ForwardCandidate, 77),
            res(0, DiscardRoute, 0),
            false,
            "fresh DiscardRoute revokes",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(0, HAInactive, 0),
            false,
            "fresh HAInactive revokes",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(0, TableUnavailable, 0),
            false,
            "fresh TableUnavailable revokes",
        ),
        (
            res(824, ForwardCandidate, 77),
            res(0, FabricRedirect, 0),
            false,
            "fresh FabricRedirect revokes",
        ),
    ];
    for (stored, fresh, pinned, why) in cases {
        assert_eq!(tunneled_hit_stays_pinned(stored, fresh), pinned, "{why}");
    }
}

/// #10605 control: the SAME stale PBR steer with an UNTUNNELED decision still
/// revalidates. Pins the exemption's scope — widening it past tunneled
/// decisions reds here.
#[test]
fn an_untunneled_pbr_steer_still_revalidates_on_hit_10605() {
    let forwarding = forwarding_with_empty_blue_pbr();
    let flow = v4_flow(5201);
    let sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        decision(),
        false,
    )
    .expect("an untunneled stale PBR steer must produce a route-transition result");
    assert_eq!(route.canonical_key, flow.forward_key);
}

/// #10605: a TUNNELED decision under a DROP PBR term still defers to the
/// ordinary evaluator — the exemption must not swallow the deny. The route
/// revalidator returns None (Drop terms are owned by the composed static
/// evaluator), and the ordinary evaluator produces the Discard verdict with
/// its revocation key.
#[test]
fn a_tunneled_pbr_drop_still_denies_via_the_ordinary_evaluator_10605() {
    let forwarding = forwarding_with_input_filter(
        LAN_IFINDEX,
        false,
        vec![pbr_term("pbr-drop", "5201", "discard")],
    );
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let mut tunneled = decision();
    tunneled.resolution.tunnel_endpoint_id = 1;

    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &flow.forward_key,
            &flow,
            &frame(),
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            tunneled,
            false,
        )
        .is_none(),
        "a Drop PBR term produces no route-transition result (owned by the \
         ordinary evaluator), tunneled or not"
    );
    let hit = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    )
    .0
    .expect("the Drop term must still produce a deny verdict for tunnels");
    assert_eq!(
        hit.eval.action,
        crate::filter::FilterAction::Discard,
        "the backstop verdict for a tunneled Drop steer is a Discard"
    );
    assert_eq!(hit.revoked_key.as_ref(), Some(&flow.forward_key));
}
// #12056: local miss arms precede table lookup, so unchanged local sessions
// must remain live while static-PBR identity changes and address removal must
// still trigger route revalidation.
const PROTO_UDP_12056: u8 = crate::ip_proto::PROTO_UDP;

fn forwarding_with_ri_local_12056(
    v6: bool,
    interface_nat: bool,
    pbr_target: Option<&str>,
    nat_owner: &str,
    has_local_address: bool,
) -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    let (blue_domain, _) = crate::session::install_table_identity("blue");
    let (nat_owner_domain, _) = crate::session::install_table_identity(nat_owner);
    let family = if v6 { "inet6" } else { "inet" };
    let local_address = if has_local_address {
        vec![InterfaceAddressSnapshot {
            family: family.into(),
            address: if v6 {
                "2001:db8:0:61::1/64".into()
            } else {
                "10.0.61.1/24".into()
            },
            ..Default::default()
        }]
    } else {
        Vec::new()
    };
    let nat_address = if has_local_address {
        vec![InterfaceAddressSnapshot {
            family: family.into(),
            address: if v6 {
                "2001:db8:0:80::8/64".into()
            } else {
                "172.16.80.8/24".into()
            },
            ..Default::default()
        }]
    } else {
        Vec::new()
    };
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.routing_instance = "blue".into();
            iface.routing_domain = blue_domain;
            iface.addresses = local_address.clone();
            if pbr_target.is_some() {
                if v6 {
                    iface.filter_input_v6 = "edge-in".into();
                } else {
                    iface.filter_input_v4 = "edge-in".into();
                }
            }
        } else if interface_nat && iface.ifindex == 12 {
            iface.routing_instance = nat_owner.to_string();
            iface.routing_domain = nat_owner_domain;
            iface.addresses = nat_address.clone();
        }
    }
    for (name, routing_instance, ifindex) in [("blue0", "blue", 101), ("green0", "green", 102)] {
        let (domain, _) = crate::session::install_table_identity(routing_instance);
        snapshot.interfaces.push(InterfaceSnapshot {
            name: name.into(),
            zone: "lan".into(),
            routing_instance: routing_instance.into(),
            routing_domain: domain,
            linux_name: name.into(),
            ifindex,
            addresses: vec![InterfaceAddressSnapshot {
                family: family.into(),
                address: if v6 {
                    format!(
                        "2001:db8:{}::1/64",
                        if routing_instance == "blue" {
                            "250"
                        } else {
                            "251"
                        }
                    )
                } else {
                    format!(
                        "10.{}.0.1/24",
                        if routing_instance == "blue" {
                            "250"
                        } else {
                            "251"
                        }
                    )
                },
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    if interface_nat {
        snapshot.source_nat_rules = vec![crate::SourceNATRuleSnapshot {
            name: "snat".into(),
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["0.0.0.0/0".into(), "::/0".into()],
            interface_mode: true,
            ..Default::default()
        }];
    }
    if let Some(routing_instance) = pbr_target {
        let mut term = pbr_term("pbr-route", "5201", "accept");
        term.protocols = vec!["tcp".into(), "udp".into()];
        term.routing_instance = routing_instance.into();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "edge-in".into(),
            family: family.into(),
            terms: vec![term],
            ..Default::default()
        }];
    }
    build_forwarding_state(&snapshot)
}

fn local_flow_12056(v6: bool, proto: u8, interface_nat: bool) -> SessionFlow {
    let addr_family = if v6 {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    };
    let src = if v6 {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0x61, 0, 0, 0, 0x102))
    } else {
        IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))
    };
    let dst = match (v6, interface_nat) {
        (true, true) => IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0x80, 0, 0, 0, 8)),
        (true, false) => IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0x61, 0, 0, 0, 1)),
        (false, true) => IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)),
        (false, false) => IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1)),
    };
    SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: SessionKey {
            addr_family,
            protocol: proto,
            src_ip: src,
            dst_ip: dst,
            src_port: 12345,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: crate::session::install_table_identity("blue").0,
        },
    }
}

fn miss_install_table_12056(
    forwarding: &ForwardingState,
    flow: &SessionFlow,
    v6: bool,
) -> Option<(u32, u32)> {
    match crate::afxdp::forwarding::ingress_route_table_override(
        forwarding,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, v6),
        flow,
        Some(TEST_LAN_ZONE_ID),
        None,
        0,
        None,
    ) {
        crate::afxdp::forwarding::RouteOverride::Table { domain, check, .. } => {
            Some((domain, check))
        }
        crate::afxdp::forwarding::RouteOverride::None => None,
        crate::afxdp::forwarding::RouteOverride::Drop => {
            panic!("permit-only local test fixture must not return RouteOverride::Drop")
        }
    }
}

fn local_decision_12056(
    local: crate::afxdp::ForwardingResolution,
    stamp: (u32, u32),
) -> SessionDecision {
    SessionDecision {
        resolution: local,
        nat: NatDecision::default(),
        install_table_domain: stamp.0,
        install_table_check: stamp.1,
    }
}

#[test]
fn unchanged_ri_local_miss_arms_keep_sessions_for_v4_v6_tcp_udp_12056() {
    for v6 in [false, true] {
        for proto in [PROTO_TCP, PROTO_UDP_12056] {
            for interface_nat in [false, true] {
                let forwarding =
                    forwarding_with_ri_local_12056(v6, interface_nat, None, "blue", true);
                let flow = local_flow_12056(v6, proto, interface_nat);
                let local = if interface_nat {
                    crate::afxdp::forwarding::interface_nat_local_resolution_on_session_miss(
                        &forwarding,
                        flow.dst_ip,
                        proto,
                        Some(if v6 { "blue.inet6.0" } else { "blue.inet.0" }),
                    )
                } else {
                    crate::afxdp::forwarding::ingress_interface_local_resolution_on_session_miss(
                        &forwarding,
                        LAN_IFINDEX,
                        0,
                        flow.dst_ip,
                        proto,
                    )
                }
                .unwrap_or_else(|| {
                    panic!("selected local miss arm must match: v6={v6}, proto={proto}, interface_nat={interface_nat}")
                });
                assert_eq!(
                    local.disposition,
                    crate::afxdp::ForwardingDisposition::LocalDelivery
                );
                let native_identity = crate::session::install_table_identity("blue");
                let pbr_install_table = miss_install_table_12056(&forwarding, &flow, v6)
                    .expect("native RI miss must select its route table");
                assert_eq!(pbr_install_table, native_identity);
                let stamp = crate::afxdp::forwarding::install_table_stamp_for_miss(
                    Some(pbr_install_table),
                    false,
                    local,
                );
                assert_eq!(stamp, native_identity);
                let stored = local_decision_12056(local, stamp);
                let mut sessions = SessionTable::new();
                sessions.set_filter_revalidation_gen(7);
                assert!(sessions.install_with_protocol_with_origin(
                    flow.forward_key.clone(),
                    stored,
                    metadata(),
                    SessionOrigin::ForwardFlow,
                    1_000,
                    proto,
                    0,
                ));
                let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
                let route = revalidate_static_pbr_route_on_session_hit(
                    &forwarding,
                    &neighbors,
                    &sessions,
                    &flow.forward_key,
                    &flow,
                    &frame(),
                    meta(LAN_IFINDEX as u32, 0, v6),
                    Some(TEST_LAN_ZONE_ID),
                    stored,
                    false,
                );
                assert!(
                    route.is_none(),
                    "unchanged RI local arm revoked v6={v6}, proto={proto}, interface_nat={interface_nat}: {route:?}"
                );
            }
        }
    }
}

#[test]
fn static_pbr_local_session_tracks_retarget_and_address_removal_12056() {
    for v6 in [false, true] {
        for proto in [PROTO_TCP, PROTO_UDP_12056] {
            for interface_nat in [false, true] {
                let blue_identity = crate::session::install_table_identity("blue");
                let forwarding =
                    forwarding_with_ri_local_12056(v6, interface_nat, Some("blue"), "blue", true);
                let flow = local_flow_12056(v6, proto, interface_nat);
                let local = if interface_nat {
                    crate::afxdp::forwarding::interface_nat_local_resolution_on_session_miss(
                        &forwarding,
                        flow.dst_ip,
                        proto,
                        Some(if v6 { "blue.inet6.0" } else { "blue.inet.0" }),
                    )
                } else {
                    crate::afxdp::forwarding::ingress_interface_local_resolution_on_session_miss(
                        &forwarding,
                        LAN_IFINDEX,
                        0,
                        flow.dst_ip,
                        proto,
                    )
                }
                .unwrap_or_else(|| {
                    panic!("local miss arm must match: v6={v6}, proto={proto}, interface_nat={interface_nat}")
                });
                let pbr_install_table = miss_install_table_12056(&forwarding, &flow, v6)
                    .expect("static PBR miss must select its route table");
                assert_eq!(pbr_install_table, blue_identity);
                let stamp = crate::afxdp::forwarding::install_table_stamp_for_miss(
                    Some(pbr_install_table),
                    false,
                    local,
                );
                assert_eq!(stamp, blue_identity);
                let stored = local_decision_12056(local, stamp);
                let mut sessions = SessionTable::new();
                sessions.set_filter_revalidation_gen(7);
                assert!(sessions.install_with_protocol_with_origin(
                    flow.forward_key.clone(),
                    stored,
                    metadata(),
                    SessionOrigin::ForwardFlow,
                    1_000,
                    proto,
                    0,
                ));
                let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
                let unchanged = revalidate_static_pbr_route_on_session_hit(
                    &forwarding,
                    &neighbors,
                    &sessions,
                    &flow.forward_key,
                    &flow,
                    &frame(),
                    meta(LAN_IFINDEX as u32, 0, v6),
                    Some(TEST_LAN_ZONE_ID),
                    stored,
                    false,
                );
                assert!(
                    unchanged.is_none(),
                    "unchanged static PBR local arm revoked v6={v6}, proto={proto}, interface_nat={interface_nat}: {unchanged:?}"
                );

                for (target, has_local_address) in [("green", true), ("blue", false)] {
                    let changed = forwarding_with_ri_local_12056(
                        v6,
                        interface_nat,
                        Some(target),
                        "blue",
                        has_local_address,
                    );
                    let route = revalidate_static_pbr_route_on_session_hit(
                        &changed,
                        &neighbors,
                        &sessions,
                        &flow.forward_key,
                        &flow,
                        &frame(),
                        meta(LAN_IFINDEX as u32, 0, v6),
                        Some(TEST_LAN_ZONE_ID),
                        stored,
                        false,
                    )
                    .expect("retarget or address removal must trigger route revalidation");
                    assert_eq!(route.revoked_key.as_ref(), Some(&flow.forward_key));
                    assert_eq!(
                        (route.install_table_domain, route.install_table_check),
                        crate::session::install_table_identity(target)
                    );
                    assert_eq!(
                        route.resolution.disposition,
                        crate::afxdp::ForwardingDisposition::NoRoute,
                        "the local destination must not remain reachable in the retargeted/updated table"
                    );
                }
            }
        }
    }
}

#[test]
fn pbr_revalidation_keeps_interface_nat_local_delivery_in_owner_table_12086() {
    let initial = forwarding_with_ri_local_12056(false, true, Some("blue"), "blue", true);
    let flow = local_flow_12056(false, PROTO_TCP, true);
    let local = crate::afxdp::forwarding::interface_nat_local_resolution_on_session_miss(
        &initial,
        flow.dst_ip,
        PROTO_TCP,
        Some("blue.inet.0"),
    )
    .expect("initial owner table must local-deliver the WAN SNAT address");
    let blue_identity = crate::session::install_table_identity("blue");
    let stored = local_decision_12056(local, blue_identity);
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        stored,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));

    let retargeted = forwarding_with_ri_local_12056(false, true, Some("green"), "green", true);
    let route = revalidate_static_pbr_route_on_session_hit(
        &retargeted,
        &std::sync::Arc::new(ShardedNeighborMap::new()),
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        stored,
        false,
    )
    .expect("retargeted PBR table must revalidate the local session");
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::LocalDelivery,
        "the retargeted table owns the interface-NAT address",
    );
    assert_eq!(route.resolution.local_ifindex, 12);
    assert_eq!(
        (route.install_table_domain, route.install_table_check),
        crate::session::install_table_identity("green"),
    );
}

/// #12642: a same-table local-arm change must not be pinned merely because the
/// fresh interface-NAT helper resolves to LocalDelivery. Model a WG tunnel
/// becoming the current table-scoped owner of the local address.
#[test]
fn pbr_revalidation_rejects_changed_wg_local_arm_with_same_identity_12642() {
    let mut forwarding = forwarding_with_ri_local_12056(false, true, Some("blue"), "blue", true);
    let flow = local_flow_12056(false, PROTO_TCP, true);
    let local = crate::afxdp::forwarding::interface_nat_local_resolution_on_session_miss(
        &forwarding,
        flow.dst_ip,
        PROTO_TCP,
        Some("blue.inet.0"),
    )
    .expect("initial owner table must local-deliver the address");
    let identity = crate::session::install_table_identity("blue");
    let stored = local_decision_12056(local, identity);
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        stored,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let address = match flow.dst_ip {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => unreachable!("the fixture flow is IPv4"),
    };
    forwarding
        .interface_nat_v4
        .entry(address)
        .or_default()
        .insert("blue.inet.0".to_string(), 400);
    forwarding
        .interface_nat_tables_v4
        .entry(address)
        .or_default()
        .insert("blue.inet.0".to_string());
    forwarding.tunnel_endpoint_by_ifindex.insert(400, 1);
    let fresh = crate::afxdp::forwarding::interface_nat_local_resolution_on_session_miss(
        &forwarding,
        flow.dst_ip,
        PROTO_TCP,
        Some("blue.inet.0"),
    )
    .expect("the changed tunnel-local arm must still resolve");
    assert_eq!(
        fresh.disposition,
        crate::afxdp::ForwardingDisposition::LocalDelivery
    );
    assert_ne!(fresh, stored.resolution);
    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &std::sync::Arc::new(ShardedNeighborMap::new()),
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        stored,
        false,
    )
    .expect("same-identity changed local arm must revalidate");
    assert_eq!(route.resolution, fresh);
    assert_eq!(
        (route.install_table_domain, route.install_table_check),
        identity,
    );
}

/// #12642: the tail equality also rejects address loss when the PBR identity
/// remains unchanged. Without full-resolution equality, this would pin NoRoute.
#[test]
fn pbr_revalidation_rejects_removed_local_address_with_same_identity_12642() {
    let initial = forwarding_with_ri_local_12056(false, true, Some("blue"), "blue", true);
    let flow = local_flow_12056(false, PROTO_TCP, true);
    let local = crate::afxdp::forwarding::interface_nat_local_resolution_on_session_miss(
        &initial,
        flow.dst_ip,
        PROTO_TCP,
        Some("blue.inet.0"),
    )
    .expect("initial owner table must local-deliver the address");
    let identity = crate::session::install_table_identity("blue");
    let stored = local_decision_12056(local, identity);
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        stored,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let forwarding = forwarding_with_ri_local_12056(false, true, Some("blue"), "blue", false);
    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &std::sync::Arc::new(ShardedNeighborMap::new()),
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        stored,
        false,
    )
    .expect("removed address must revalidate under unchanged table identity");
    assert_eq!(
        (route.install_table_domain, route.install_table_check),
        identity,
    );
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::NoRoute,
    );
}
#[test]
fn removing_static_pbr_revalidates_local_session_under_native_ri_12056() {
    let forwarding = forwarding_with_ri_local_12056(false, true, Some("green"), "green", true);
    let flow = local_flow_12056(false, PROTO_TCP, true);
    let local = crate::afxdp::forwarding::interface_nat_local_resolution_on_session_miss(
        &forwarding,
        flow.dst_ip,
        PROTO_TCP,
        Some("green.inet.0"),
    )
    .expect("WAN SNAT destination must use the interface-NAT local arm");
    assert_eq!(local.local_ifindex, 12);
    let pbr_install_table = miss_install_table_12056(&forwarding, &flow, false)
        .expect("matching green PBR term must select its table");
    assert_eq!(
        pbr_install_table,
        crate::session::install_table_identity("green")
    );
    let stamp = crate::afxdp::forwarding::install_table_stamp_for_miss(
        Some(pbr_install_table),
        false,
        local,
    );
    assert_eq!(stamp, crate::session::install_table_identity("green"));
    let stored = local_decision_12056(local, stamp);
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        stored,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));

    let native = forwarding_with_ri_local_12056(false, true, None, "green", true);
    let native_identity =
        miss_install_table_12056(&native, &flow, false).expect("native RI must select blue");
    assert_eq!(
        native_identity,
        crate::session::install_table_identity("blue")
    );
    let route = revalidate_static_pbr_route_on_session_hit(
        &native,
        &std::sync::Arc::new(ShardedNeighborMap::new()),
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        stored,
        false,
    )
    .expect("removing green PBR must revalidate against the native blue identity");
    assert_eq!(route.revoked_key.as_ref(), Some(&flow.forward_key));
    assert_eq!(
        (route.install_table_domain, route.install_table_check),
        crate::session::install_table_identity("blue")
    );
    assert_eq!(
        route.resolution.disposition,
        crate::afxdp::ForwardingDisposition::NoRoute
    );
}

/// #12056: a firewall-local address on a DIFFERENT interface is reached
/// through the FIB local route, not either ingress-local miss arm. An
/// established session must keep that unchanged local resolution when the
/// route identity still matches; treating every non-ingress local address as
/// stale discards the first ACK before host-bound gates run.
#[test]
fn unchanged_non_ingress_fib_local_session_is_not_revoked_12056() {
    let mut snapshot = policy_deny_snapshot();
    // Belt-and-braces only: policy_deny_snapshot has no SNAT rules, so clear()
    // is a no-op. The address stays in local_v4; the FIB lookup then selects
    // LocalDelivery, exercising the non-ingress FIB-local arm.
    snapshot.source_nat_rules.clear();
    let forwarding = build_forwarding_state(&snapshot);
    let mut flow = local_flow_12056(false, PROTO_TCP, false);
    flow.dst_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
    flow.forward_key.dst_ip = flow.dst_ip;
    flow.forward_key.routing_domain = 0;
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let resolution = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        flow.dst_ip,
        None,
    )
    .resolution;
    assert_eq!(
        resolution.disposition,
        crate::afxdp::ForwardingDisposition::LocalDelivery,
        "the WAN interface address must resolve through the FIB local arm"
    );
    assert_ne!(resolution.local_ifindex, LAN_IFINDEX);
    let stored = local_decision_12056(resolution, (0, 0));
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        stored,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &frame(),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        stored,
        false,
    );
    assert!(
        route.is_none(),
        "unchanged FIB-local resolution with the same route identity must not revoke: {route:?}"
    );
}
/// #13648: a per-packet term takes the session-hit path away from the static
/// PBR deny evaluator. A coexisting PBR discard must still be enforced.
fn pbr_deny_after_per_packet_fixture(
    v6: bool,
    deny_action: &str,
) -> (ForwardingState, SessionFlow) {
    let dscp = FirewallTermSnapshot {
        name: "ef-accept".into(),
        protocols: vec!["tcp".into()],
        dscp_values: vec![46],
        action: "accept".into(),
        ..Default::default()
    };
    let count_fallthrough = FirewallTermSnapshot {
        name: "count-before-pbr".into(),
        protocols: vec!["tcp".into()],
        next_term: true,
        count: "before-pbr-counter".into(),
        ..Default::default()
    };
    let pbr = pbr_term("pbr-drop", "5201", deny_action);
    let forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, v6, vec![dscp, count_fallthrough, pbr]);
    (forwarding, if v6 { v6_flow(5201) } else { v4_flow(5201) })
}

#[test]
fn per_packet_shape_preserves_pbr_discard_on_hit_13648() {
    for v6 in [false, true] {
        let (forwarding, flow) = pbr_deny_after_per_packet_fixture(v6, "discard");
        let filter =
            crate::filter::interface_input_filter(&forwarding.filter_state, LAN_IFINDEX, v6)
                .expect("the filter is attached");
        assert!(filter.varies_per_packet_within_flow());
        assert!(filter.affects_route_lookup);
        let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));
        let (hit, already_counted) = evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &flow.forward_key,
            &frame(),
            Some(&flow),
            meta(LAN_IFINDEX as u32, 0, v6),
            Some(TEST_LAN_ZONE_ID),
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            0,
        );
        let hit = hit.expect("PBR discard must produce a session-hit verdict");
        assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
        assert_eq!(
            hit.log_source,
            crate::afxdp::event_emit::FilterLogSource::Pbr
        );
        assert!(already_counted, "PBR deny replay must be counted");
        crate::filter::flush_recorded_filter_counters();
        crate::policy::flush_recorded_policy_hit_counters();
        assert_eq!(
            filter.terms[2]
                .counter
                .packets
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the PBR deny counter must be charged once"
        );
        // #13765: the per-packet fix (#13648) must charge the preceding
        // counted fall-through exactly once as well — packets AND bytes.
        // The pre-fix session-hit arm counted it in the non-routing walk
        // and again in the counted routing-instance replay.
        assert_eq!(
            filter.terms[1]
                .counter
                .packets
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "a preceding fall-through counter must be charged exactly once"
        );
        let expected_bytes = meta(LAN_IFINDEX as u32, 0, v6).pkt_len as u64;
        assert_eq!(
            filter.terms[1]
                .counter
                .bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            expected_bytes,
            "a preceding fall-through counter bytes must be charged exactly once"
        );
        assert_eq!(
            filter.terms[2]
                .counter
                .bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            expected_bytes,
            "the PBR deny counter bytes must be charged exactly once"
        );
    }
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

#[test]
fn per_packet_shape_preserves_pbr_reject_on_hit_13648() {
    let (forwarding, flow) = pbr_deny_after_per_packet_fixture(false, "reject");
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));
    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        crate::afxdp::ForwardingDisposition::ForwardCandidate,
        0,
    );
    let hit = hit.expect("PBR reject must produce a session-hit verdict");
    assert!(matches!(
        hit.eval.action,
        crate::filter::FilterAction::Reject(_)
    ));
    assert_eq!(
        hit.log_source,
        crate::afxdp::event_emit::FilterLogSource::Pbr
    );
}

/// #14120: a host-bound (LocalDelivery) established flow's input policer has
/// no TX-selection leg and no flow cache, so its stored handles must meter
/// EVERY hit. First (stale) hit captures + meters; subsequent Fresh hits
/// replay the stored handles. A transit (ForwardCandidate) hit must NOT
/// meter here — its TX-selection leg owns the charge exactly once.
///
/// Fail-on-revert: metering on Fresh hits removed -> second packet passes;
/// disposition gate removed -> the transit control also drops.
#[test]
fn local_delivery_hit_replays_input_policer_14120() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "police".into(),
            protocols: vec!["tcp".into()],
            destination_ports: vec!["5201".into()],
            policer: "host-pol".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![crate::ThreeColorPolicerSnapshot {
        name: "host-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 1_000,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let flow = v4_flow(5201);
    let local_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            ..decision().resolution
        },
        ..decision()
    };
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        local_decision,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    // Hit 1 (stale stamp): captures handles, meters conforming packet, passes.
    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    assert!(
        hit.is_none(),
        "conforming host-bound hit must pass: {hit:?}"
    );
    assert_eq!(
        forwarding.filter_state.three_color_policer_statuses()[0].green_packets,
        1,
        "first host-bound hit charged exactly once",
    );
    // Hit 2 (now Fresh): stored handles replay — over-rate packet drops.
    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    let hit = hit.expect("over-rate host-bound hit must produce a policer verdict");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(
        forwarding.filter_state.three_color_policer_statuses()[0].drop_packets >= 1,
        "red hit must be charged",
    );
}

/// #14120 control: the SAME policed filter on a transit disposition must not
/// be charged by the session-hit evaluator (TX-selection owns it once).
#[test]
fn transit_hit_defers_input_policer_to_tx_selection_14120() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "police".into(),
            protocols: vec!["tcp".into()],
            destination_ports: vec!["5201".into()],
            policer: "host-pol".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![crate::ThreeColorPolicerSnapshot {
        name: "host-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 1_000,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    for _ in 0..3 {
        let (hit, _) = evaluate_input_filter_on_session_hit(
            &forwarding,
            &mut sessions,
            &flow.forward_key,
            &frame(),
            Some(&flow),
            m,
            Some(TEST_LAN_ZONE_ID),
            ForwardingDisposition::ForwardCandidate,
            1_000,
        );
        assert!(hit.is_none(), "transit hit passes regardless of policer");
    }
    let status = forwarding.filter_state.three_color_policer_statuses();
    assert_eq!(
        status[0].green_packets, 0,
        "transit hits must not charge here"
    );
    assert_eq!(status[0].drop_packets, 0);
}

/// #14317: after a config-generation bump a Stale LocalDelivery hit must
/// capture its policer with the packet's REAL L4 identity. A port-scoped
/// policer term (`destination-port 22`) cannot match under
/// `TermMatchExtra::default()` (ports are in the flow, but tcp-flags/icmp
/// constraints are not), yet the decisive observable is the port-scoped
/// capture: with burst 1 the first 900-byte packet passes, the second drops.
/// Pre-fix the Stale arm captures with `default()` semantics for the
/// per-packet flags — this cell pins the port-scoped capture+meter, and the
/// NoLocalEntry cell below pins the sessionless arm.
#[test]
fn stale_local_delivery_policer_captures_with_packet_extra_14317() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "police-ssh".into(),
            protocols: vec!["tcp".into()],
            destination_ports: vec!["22".into()],
            policer: "host-pol".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![crate::ThreeColorPolicerSnapshot {
        name: "host-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 1_000,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    // dst_port 22 (not the fixture's 5201): the policer term is port-scoped.
    let flow = v4_flow(22);
    let local_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            ..decision().resolution
        },
        ..decision()
    };
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        local_decision,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    // The build_policy_deny_tcp_syn_frame is 10.0.61.102:12345 -> .200:5201;
    // its ports do not match flow(22). Build the extra from the flow instead
    // by using a frame whose L4 the helper reads only for per-packet flags:
    // capture reads ports from `flow`, so the decisive path is exercised.
    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    assert!(hit.is_none(), "conforming stale hit must pass: {hit:?}");
    assert_eq!(
        forwarding.filter_state.three_color_policer_statuses()[0].green_packets,
        1,
        "stale host-bound hit must capture+meter its port-scoped policer (#14317)",
    );
    // Fresh replay must retain the handles: second over-rate packet drops.
    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    let hit = hit.expect("over-rate fresh hit must drop via stored policer");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(hit.eval.policer_drop, "drop must be the policer verdict");
}

/// #14317: a NoLocalEntry (sessionless) LocalDelivery hit has no entry to
/// store handles on, so it must meter INLINE on every packet. Pre-fix this
/// arm returned only the static verdict — policer status stayed at zero and
/// an over-burst flood was delivered unmetered.
#[test]
fn no_local_entry_local_delivery_meters_input_policer_inline_14317() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "police-ssh".into(),
            protocols: vec!["tcp".into()],
            destination_ports: vec!["22".into()],
            policer: "host-pol".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![crate::ThreeColorPolicerSnapshot {
        name: "host-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 1_000,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let flow = v4_flow(22);
    // No session installed at all => filter_revalidation_target == NoLocalEntry.
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    assert!(
        hit.is_none(),
        "conforming sessionless packet must pass: {hit:?}"
    );
    assert_eq!(
        forwarding.filter_state.three_color_policer_statuses()[0].green_packets,
        1,
        "NoLocalEntry host-bound packet must meter inline (#14317)",
    );
    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    let hit = hit.expect("over-rate sessionless packet must drop on policer");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(hit.eval.policer_drop);
}

/// #15794: a NoLocalEntry LocalDelivery hit with `then count` + policer must
/// charge its term counter once per packet. Pre-fix the conforming arm
/// returned `(None, true)` — conflating policer metering with term counting —
/// and the red-policed arm returned `(Some, true)`, so the caller in
/// poll_descriptor/mod.rs skipped `evaluate_non_pbr_input_filter_counters_cached`
/// for both and `then count` never incremented.
///
/// Fixture: one term carries BOTH `count` and `policer` (host-pol, burst
/// 1000): packet 1 (900B) conforms/green, packet 2 (900B) is red/dropped.
/// Both must increment the term counter exactly once, and report
/// `already_counted == false` so the caller charges it (the helper itself
/// does not run the counted walk on these arms).
#[test]
fn no_local_entry_local_delivery_count_increments_with_policer_15794() {
    use std::sync::atomic::Ordering;
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "police-count".into(),
            protocols: vec!["tcp".into()],
            destination_ports: vec!["22".into()],
            policer: "host-pol".into(),
            count: "policed-hits".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![crate::ThreeColorPolicerSnapshot {
        name: "host-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 1_000,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let flow = v4_flow(22);
    let filter =
        crate::filter::interface_input_filter(&forwarding.filter_state, LAN_IFINDEX, false)
            .expect("the filter is attached");
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    // Packet 1: conforming (green) — passes, policer meters, but term
    // counter was NOT charged by this helper, so counted must be false
    // and the caller-side cached-counter walk must charge it once.
    let (hit, counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    assert!(hit.is_none(), "conforming packet must pass: {hit:?}");
    assert!(
        !counted,
        "conforming NoLocalEntry policer arm must report counted=false \
         so the caller charges then count (#15794)"
    );
    assert_eq!(
        forwarding.filter_state.three_color_policer_statuses()[0].green_packets,
        1,
        "policer still meters the conforming packet"
    );
    // Simulate the caller (mod.rs): charge cached counters iff !counted.
    if !counted {
        evaluate_non_pbr_input_filter_counters_cached(&forwarding, Some(&flow), m)
            .for_each(|c| crate::filter::record_filter_counter(c, m.pkt_len as u64));
    }
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.packets.load(Ordering::Relaxed),
        1,
        "then count must increment once for the conforming packet (#15794)"
    );
    // Packet 2: red / policer drop.
    let (hit, counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    let hit = hit.expect("over-rate packet must drop on policer");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(hit.eval.policer_drop);
    assert!(
        !counted,
        "red-policed NoLocalEntry arm must report counted=false so the \
         caller charges then count (#15794)"
    );
    if !counted {
        evaluate_non_pbr_input_filter_counters_cached(&forwarding, Some(&flow), m)
            .for_each(|c| crate::filter::record_filter_counter(c, m.pkt_len as u64));
    }
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.packets.load(Ordering::Relaxed),
        2,
        "then count must increment once for the red-policed packet (#15794)"
    );
}

/// #15794 Fresh-arm twin: a Fresh LocalDelivery hit whose stored policer
/// goes red must also report counted=false (pre-fix it returned true, so
/// the caller skipped the term counter for the dropped packet).
#[test]
fn fresh_local_delivery_red_policer_reports_uncounted_15794() {
    use std::sync::atomic::Ordering;
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "police-count".into(),
            protocols: vec!["tcp".into()],
            destination_ports: vec!["5201".into()],
            policer: "host-pol".into(),
            count: "policed-hits".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![crate::ThreeColorPolicerSnapshot {
        name: "host-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 1_000,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let flow = v4_flow(5201);
    let filter =
        crate::filter::interface_input_filter(&forwarding.filter_state, LAN_IFINDEX, false)
            .expect("the filter is attached");
    let local_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            ..decision().resolution
        },
        ..decision()
    };
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        local_decision,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    // Hit 1 (Stale): captures + meters conforming packet, stamps Fresh.
    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    assert!(hit.is_none(), "conforming stale hit must pass: {hit:?}");
    // Hit 2 (Fresh): stored policer now red -> drop, counted must be false.
    let (hit, counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    let hit = hit.expect("over-rate fresh hit must drop via stored policer");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(hit.eval.policer_drop);
    assert!(
        !counted,
        "red-policed Fresh arm must report counted=false so the caller \
         charges then count (#15794)"
    );
    if !counted {
        evaluate_non_pbr_input_filter_counters_cached(&forwarding, Some(&flow), m)
            .for_each(|c| crate::filter::record_filter_counter(c, m.pkt_len as u64));
    }
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        filter.terms[0].counter.packets.load(Ordering::Relaxed),
        1,
        "then count must increment for the red-policed Fresh packet (#15794)"
    );
}

/// #15794 Stale-arm twin: a Stale LocalDelivery hit that captures its
/// policer and goes red on that first metered packet must also report
/// counted=false.
#[test]
fn stale_local_delivery_red_policer_reports_uncounted_15794() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "police-count".into(),
            protocols: vec!["tcp".into()],
            destination_ports: vec!["5201".into()],
            policer: "host-pol".into(),
            count: "policed-hits".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    // Burst 100 < 900-byte packet: first metered packet is already red.
    snapshot.three_color_policers = vec![crate::ThreeColorPolicerSnapshot {
        name: "host-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 100,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let flow = v4_flow(5201);
    let local_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            ..decision().resolution
        },
        ..decision()
    };
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        local_decision,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    let (hit, counted) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::LocalDelivery,
        1_000,
    );
    let hit = hit.expect("over-burst stale hit must drop via captured policer");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(hit.eval.policer_drop);
    assert!(
        !counted,
        "red-policed Stale arm must report counted=false so the caller \
         charges then count (#15794)"
    );
}

fn log_term_15949() -> FirewallTermSnapshot {
    FirewallTermSnapshot { name: "logged".into(), protocols: vec!["tcp".into()], destination_ports: vec!["5201".into()], action: "accept".into(), log: true, ..Default::default() }
}

#[test]
fn fresh_static_hit_emits_log_15949() {
    let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![log_term_15949()]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));
    for i in 0..3 {
        let (hit, counted) = evaluate_input_filter_on_session_hit(&forwarding, &mut sessions, &flow.forward_key, &frame(), Some(&flow), meta(LAN_IFINDEX as u32, 0, false), Some(TEST_LAN_ZONE_ID), ForwardingDisposition::LocalDelivery, 1_000);
        let hit = hit.unwrap_or_else(|| panic!("#15949: fresh static hit {i} must carry log"));
        assert_eq!(hit.eval.action, crate::filter::FilterAction::Accept);
        assert!(hit.eval.cached_log.is_some(), "hit {i} must carry cached_log");
        assert!(!counted);
    }
}

#[test]
fn stale_then_fresh_static_hits_emit_log_15949() {
    let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![log_term_15949()]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, None);
    for i in 0..3 {
        let (hit, _) = evaluate_input_filter_on_session_hit(&forwarding, &mut sessions, &flow.forward_key, &frame(), Some(&flow), meta(LAN_IFINDEX as u32, 0, false), Some(TEST_LAN_ZONE_ID), ForwardingDisposition::LocalDelivery, 1_000);
        let hit = hit.unwrap_or_else(|| panic!("#15949: hit {i} must carry log"));
        assert!(hit.eval.cached_log.is_some(), "hit {i} cached_log");
    }
}

#[test]
fn no_local_entry_static_hit_emits_log_15949() {
    let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![log_term_15949()]);
    let flow = v4_flow(5201);
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    let (hit, _) = evaluate_input_filter_on_session_hit(&forwarding, &mut sessions, &flow.forward_key, &frame(), Some(&flow), meta(LAN_IFINDEX as u32, 0, false), Some(TEST_LAN_ZONE_ID), ForwardingDisposition::LocalDelivery, 1_000);
    let hit = hit.expect("#15949: NoLocalEntry hit must carry log");
    assert!(hit.eval.cached_log.is_some());
}

/// #15949 H34-04 zombie: gen-1 policer removed in gen-2 (filter now accept-only,
/// no policer) => stale hit must clear stored handles, fresh hit must not drop.
#[test]
fn zombie_policer_cleared_when_filter_loses_policer_15949() {
    // Gen-2 forwarding: same filter name/shape but NO policer term.
    let forwarding2 = forwarding_with_input_filter(LAN_IFINDEX, false, vec![accept_term("web", "5201")]);
    let flow = v4_flow(5201);
    let local_decision = SessionDecision { resolution: ForwardingResolution { disposition: ForwardingDisposition::LocalDelivery, ..decision().resolution }, ..decision() };
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(flow.forward_key.clone(), local_decision, metadata(), SessionOrigin::ForwardFlow, 1_000, PROTO_TCP, 0));
    // Seed zombie handles: capture from a policed gen-1 filter.
    let mut snap = policy_deny_snapshot();
    snap.filters = vec![FirewallFilterSnapshot { name: "edge-in".into(), family: "inet".into(), terms: vec![FirewallTermSnapshot { name: "police".into(), protocols: vec!["tcp".into()], destination_ports: vec!["5201".into()], policer: "host-pol".into(), action: "accept".into(), ..Default::default() }], ..Default::default() }];
    snap.three_color_policers = vec![crate::ThreeColorPolicerSnapshot { name: "host-pol".into(), mode: "single-rate".into(), color_blind: true, committed_rate_bytes_per_sec: 1, committed_burst_bytes: 100, peak_or_excess_burst_bytes: 50, then_action: "discard".into(), ..Default::default() }];
    for iface in snap.interfaces.iter_mut() { if iface.ifindex == LAN_IFINDEX { iface.filter_input_v4 = "edge-in".into(); } }
    let forwarding1 = build_forwarding_state(&snap);
    let policers = crate::filter::evaluate_interface_input_filter_policers_cached(&forwarding1.filter_state, LAN_IFINDEX, false, flow.src_ip, flow.dst_ip, PROTO_TCP, 12345, 5201, 0, crate::filter::TermMatchExtra::default());
    assert!(!policers.is_empty(), "gen-1 capture must yield handles");
    sessions.set_input_policers(&flow.forward_key, policers);
    assert!(!sessions.input_policers_for(&flow.forward_key).unwrap().is_empty());
    // Stale hit under gen-2 (no policer): must clear.
    let mut m = meta(LAN_IFINDEX as u32, 0, false); m.pkt_len = 900;
    let (hit, _) = evaluate_input_filter_on_session_hit(&forwarding2, &mut sessions, &flow.forward_key, &frame(), Some(&flow), m, Some(TEST_LAN_ZONE_ID), ForwardingDisposition::LocalDelivery, 1_000);
    assert!(hit.is_none() || hit.as_ref().map(|h| h.eval.action == crate::filter::FilterAction::Accept).unwrap_or(true), "gen-2 hit must not policer-drop: {hit:?}");
    let stored = sessions.input_policers_for(&flow.forward_key).expect("entry exists");
    assert!(stored.is_empty(), "#15949: zombie handles must be cleared, got non-empty");
    // Fresh hit: also no drop.
    let (hit2, _) = evaluate_input_filter_on_session_hit(&forwarding2, &mut sessions, &flow.forward_key, &frame(), Some(&flow), m, Some(TEST_LAN_ZONE_ID), ForwardingDisposition::LocalDelivery, 1_000);
    assert!(hit2.is_none() || !hit2.as_ref().map(|h| h.eval.policer_drop).unwrap_or(false));
}

// ---- #15949 fold: RED + PBR log source ----

fn log_police_term_15949() -> FirewallTermSnapshot {
    FirewallTermSnapshot {
        name: "police-log".into(),
        protocols: vec!["tcp".into()],
        destination_ports: vec!["5201".into()],
        policer: "host-pol".into(),
        action: "accept".into(),
        log: true,
        ..Default::default()
    }
}

fn policed_forwarding_15949(terms: Vec<FirewallTermSnapshot>) -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms,
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![crate::ThreeColorPolicerSnapshot {
        name: "host-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 100,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    build_forwarding_state(&snapshot)
}

#[test]
fn fresh_red_policer_hit_carries_deny_log_15949() {
    let forwarding = policed_forwarding_15949(vec![log_police_term_15949()]);
    let flow = v4_flow(5201);
    let local_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            ..decision().resolution
        },
        ..decision()
    };
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(flow.forward_key.clone(), local_decision.clone(), metadata(), SessionOrigin::ForwardFlow, 1_000, PROTO_TCP, 0));
    sessions.mark_filter_revalidated(&flow.forward_key, LAN_IFINDEX);
    // Seed stored policers via stale hit under green? Burst 100 < 900 => first stale hit is RED.
    // Fresh arm: install + mark fresh, then set policers directly from capture.
    let policers = crate::filter::evaluate_interface_input_filter_policers_cached(&forwarding.filter_state, LAN_IFINDEX, false, flow.src_ip, flow.dst_ip, PROTO_TCP, 12345, 5201, 0, crate::filter::TermMatchExtra::default());
    assert!(!policers.is_empty());
    sessions.set_input_policers(&flow.forward_key, policers);
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    let (hit, counted) = evaluate_input_filter_on_session_hit(&forwarding, &mut sessions, &flow.forward_key, &frame(), Some(&flow), m, Some(TEST_LAN_ZONE_ID), ForwardingDisposition::LocalDelivery, 1_000);
    let hit = hit.expect("#15949 fold: fresh RED hit must produce verdict");
    assert_eq!(hit.eval.action, crate::filter::FilterAction::Discard);
    assert!(hit.eval.policer_drop);
    let log = hit.eval.cached_log.expect("#15949 fold: fresh RED hit must carry then-log");
    assert_eq!(log.log_match.action, crate::filter::FilterAction::Discard, "RED log must report DENY/Discard, not Accept");
    assert_eq!(hit.log_source, crate::afxdp::event_emit::FilterLogSource::Input);
    assert!(!counted);
}

#[test]
fn stale_red_policer_hit_carries_deny_log_15949() {
    let forwarding = policed_forwarding_15949(vec![log_police_term_15949()]);
    let flow = v4_flow(5201);
    let local_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            ..decision().resolution
        },
        ..decision()
    };
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(flow.forward_key.clone(), local_decision, metadata(), SessionOrigin::ForwardFlow, 1_000, PROTO_TCP, 0));
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    let (hit, _) = evaluate_input_filter_on_session_hit(&forwarding, &mut sessions, &flow.forward_key, &frame(), Some(&flow), m, Some(TEST_LAN_ZONE_ID), ForwardingDisposition::LocalDelivery, 1_000);
    let hit = hit.expect("#15949 fold: stale RED hit must produce verdict");
    assert!(hit.eval.policer_drop);
    let log = hit.eval.cached_log.expect("#15949 fold: stale RED hit must carry then-log");
    assert_eq!(log.log_match.action, crate::filter::FilterAction::Discard);
}

#[test]
fn no_local_entry_red_policer_hit_carries_deny_log_15949() {
    let forwarding = policed_forwarding_15949(vec![log_police_term_15949()]);
    let flow = v4_flow(5201);
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    let mut m = meta(LAN_IFINDEX as u32, 0, false);
    m.pkt_len = 900;
    let (hit, _) = evaluate_input_filter_on_session_hit(&forwarding, &mut sessions, &flow.forward_key, &frame(), Some(&flow), m, Some(TEST_LAN_ZONE_ID), ForwardingDisposition::LocalDelivery, 1_000);
    let hit = hit.expect("#15949 fold: sessionless RED hit must produce verdict");
    assert!(hit.eval.policer_drop);
    let log = hit.eval.cached_log.expect("#15949 fold: sessionless RED hit must carry then-log");
    assert_eq!(log.log_match.action, crate::filter::FilterAction::Discard);
}

#[test]
fn pbr_accepted_hit_logs_pbr_source_15949() {
    // PBR accept term with log: `then { routing-instance blue; log; accept; }`
    let mut term = pbr_term("pbr-route", "5201", "accept");
    term.log = true;
    term.count = String::new();
    let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![term]);
    let flow = v4_flow(5201);
    // Fresh: session stamped fresh under live gen so hit takes Fresh/static log arm.
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));
    let (hit, _) = evaluate_input_filter_on_session_hit(&forwarding, &mut sessions, &flow.forward_key, &frame(), Some(&flow), meta(LAN_IFINDEX as u32, 0, false), Some(TEST_LAN_ZONE_ID), ForwardingDisposition::ForwardCandidate, 0);
    let hit = hit.expect("#15949 fold: PBR accepted hit must carry log");
    assert!(hit.eval.cached_log.is_some(), "PBR accepted hit must carry log");
    assert_eq!(hit.log_source, crate::afxdp::event_emit::FilterLogSource::Pbr, "#15949 fold: routing-instance terminal term must log as Pbr, not Input");
}

#[test]
fn plain_accepted_hit_logs_input_source_15949() {
    // Control: plain (non-PBR) log term stays Input.
    let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![log_term_15949()]);
    let flow = v4_flow(5201);
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));
    let (hit, _) = evaluate_input_filter_on_session_hit(&forwarding, &mut sessions, &flow.forward_key, &frame(), Some(&flow), meta(LAN_IFINDEX as u32, 0, false), Some(TEST_LAN_ZONE_ID), ForwardingDisposition::ForwardCandidate, 0);
    let hit = hit.expect("plain accepted hit must carry log");
    assert_eq!(hit.log_source, crate::afxdp::event_emit::FilterLogSource::Input);
}

/// #17038: one PBR-term `then log` flow must name the SAME source on every
/// path that can emit its record — session-MISS (the `ingress_route_table_override`
/// cold path, which hard-codes `Pbr` in `forwarding/pbr.rs`), uncached
/// established hit (`evaluate_input_filter_on_session_hit`), flow-cache seed
/// capture (`established_input_filter_log`, frozen into the descriptor), and
/// flow-cache replay (`emit_cached_input_filter_log`). Before #17038 the seed
/// capture was a second derivation with no source and the replay hard-coded
/// `Input`, so the reason byte flipped with cache residency.
///
/// This cell drives legs (2)-(4) through the production helpers and asserts
/// one `wire_reason()`; leg (1) is the constant `FilterLogSource::Pbr` the
/// other three must equal. RED on revert: restore the hard-coded `Input` in
/// `emit_cached_input_filter_log` (or drop the `source` field) and the
/// replay leg reports `Input` while the hit leg reports `Pbr`.
#[test]
fn pbr_log_source_agrees_across_hit_seed_and_cache_replay_17038() {
    use crate::afxdp::event_emit::FilterLogSource;
    // PBR accept term with log: `then { routing-instance blue; log; accept; }`
    let mut term = pbr_term("pbr-route", "5201", "accept");
    term.log = true;
    term.count = String::new();
    let forwarding = forwarding_with_input_filter(LAN_IFINDEX, false, vec![term]);
    let flow = v4_flow(5201);
    let m = meta(LAN_IFINDEX as u32, 0, false);

    // (1) Session-MISS cold path: `forwarding/pbr.rs` emits the routing
    // walk's log with this constant for the same term.
    let miss_reason = FilterLogSource::Pbr.wire_reason();

    // (2) Uncached established hit.
    let mut sessions = table_with_session(&flow, 7, Some(LAN_IFINDEX));
    let (hit, _) = evaluate_input_filter_on_session_hit(
        &forwarding,
        &mut sessions,
        &flow.forward_key,
        &frame(),
        Some(&flow),
        m,
        Some(TEST_LAN_ZONE_ID),
        ForwardingDisposition::ForwardCandidate,
        0,
    );
    let hit = hit.expect("#17038: PBR accepted hit must carry log");
    let hit_log = hit.eval.cached_log.expect("#17038: hit log present");
    assert_eq!(hit.log_source, FilterLogSource::Pbr);
    assert_eq!(hit_log.source, FilterLogSource::Pbr);

    // (3) Flow-cache seed capture: the same single derivation the seed path
    // (`stage_flow_cache_seed`) freezes into the descriptor.
    let filter = crate::filter::interface_input_filter(
        &forwarding.filter_state,
        LAN_IFINDEX,
        false,
    )
    .expect("input filter attached");
    let seeded = established_input_filter_log(
        &forwarding,
        filter,
        &flow,
        m,
        Some(TEST_LAN_ZONE_ID),
        LAN_IFINDEX,
        crate::filter::TermMatchExtra::default(),
        None,
    )
    .expect("#17038: seed capture must carry the PBR term's log");
    assert_eq!(seeded.source, FilterLogSource::Pbr);
    // The frozen record is the hit's record: same term, same source.
    assert_eq!(seeded.log_match, hit_log.log_match);
    assert_eq!(seeded.source.wire_reason(), miss_reason);
    assert_eq!(hit.log_source.wire_reason(), miss_reason);

    // (4) Flow-cache replay: emit the seeded descriptor into a real event
    // stream and read the reason byte off the wire payload.
    let (handle, rx) = crate::event_stream::test_worker_handle(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let mut descriptor = crate::afxdp::flow_cache::RewriteDescriptor::default();
    descriptor.input_filter_log = Some(seeded);
    emit_cached_input_filter_log(&forwarding, Some(&handle), &flow, m, &descriptor, 0);
    let mut replay_reason = None;
    while let Ok(frame) = rx.try_recv() {
        if let Some(payload) = frame.decode_dataplane_event() {
            replay_reason = Some(payload.reason);
        }
    }
    assert_eq!(
        replay_reason,
        Some(miss_reason),
        "#17038: cache replay must keep the PBR reason byte, not flip to Input"
    );

    // Control: a plain (non-PBR) log term stays `Input` on the seed capture,
    // so the Pbr label is earned by the routing term, not unconditional.
    let plain_forwarding =
        forwarding_with_input_filter(LAN_IFINDEX, false, vec![log_term_15949()]);
    let plain_filter = crate::filter::interface_input_filter(
        &plain_forwarding.filter_state,
        LAN_IFINDEX,
        false,
    )
    .expect("plain input filter attached");
    let plain_seeded = established_input_filter_log(
        &plain_forwarding,
        plain_filter,
        &flow,
        m,
        Some(TEST_LAN_ZONE_ID),
        LAN_IFINDEX,
        crate::filter::TermMatchExtra::default(),
        None,
    )
    .expect("plain seed capture must carry log");
    assert_eq!(plain_seeded.source, FilterLogSource::Input);
}

// ---- #19215: per-flow ECMP hash in tunneled pin, PBR transition, and translated miss ----

fn ecmp_flow_v4(dst: Ipv4Addr, src_port: u16, dst_port: u16) -> SessionFlow {
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let dst = IpAddr::V4(dst);
    SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: src,
            dst_ip: dst,
            src_port,
            dst_port,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    }
}

fn snapshot_with_ecmp_tunnels_19215(
    table: &str,
    next_hops: Vec<&str>,
    with_pbr_to_blue: bool,
) -> crate::protocol::snapshot::ConfigSnapshot {
    let mut snapshot = policy_deny_snapshot();
    if table != "inet.0" {
        snapshot.forwarding_tables.push(table.into());
        snapshot.interfaces.push(InterfaceSnapshot {
            name: "blue0".into(),
            zone: "lan".into(),
            routing_instance: "blue".into(),
            linux_name: "blue0".into(),
            ifindex: 101,
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "10.250.0.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    if with_pbr_to_blue {
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "edge-in".into(),
            family: "inet".into(),
            terms: vec![pbr_term("pbr-route", "5201", "accept")],
            ..Default::default()
        }];
        for iface in snapshot.interfaces.iter_mut() {
            if iface.ifindex == LAN_IFINDEX {
                iface.filter_input_v4 = "edge-in".into();
            }
        }
    }
    push_gre_underlay_10630(&mut snapshot);
    push_second_gre_10630(&mut snapshot);
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: table.into(),
        family: "inet".into(),
        destination: "198.51.100.0/24".into(),
        next_hop_weights: vec![],
        next_hops: next_hops.into_iter().map(String::from).collect(),
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    snapshot
}

/// #19215 (a): 2-tunnel equal-cost ECMP in both PBR (`blue.inet.0`) and MAIN
/// (`inet.0`, no filter). A session installed with the per-flow hash's tunnel B
/// (while per-dst picks tunnel A) must stay pinned on packet-2 revalidation,
/// while removing tunnel B or retargeting PBR still revokes.
#[test]
fn dual_tunnel_ecmp_pin_uses_per_flow_hash_and_revokes_on_removal_or_retarget_19215() {
    let dst = Ipv4Addr::new(198, 51, 100, 200);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    for (table_opt, table_name, with_pbr) in [
        (Some("blue.inet.0"), "blue.inet.0", true),
        (None, "inet.0", false),
    ] {
        let forwarding = build_forwarding_state(&snapshot_with_ecmp_tunnels_19215(
            table_name,
            vec!["@gr-0/0/0.0", "@gr-0/0/0.1"],
            with_pbr,
        ));
        let per_dst = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
            &forwarding,
            &neighbors,
            IpAddr::V4(dst),
            table_opt,
        )
        .resolution;
        assert_eq!(
            per_dst.disposition,
            ForwardingDisposition::ForwardCandidate,
            "fixture liveness ({table_name}): per-dst pick must be live"
        );
        assert!(
            matches!(per_dst.tunnel_endpoint_id, 824 | 825),
            "fixture liveness ({table_name}): per-dst must pick tunnel 824 or 825, got {}",
            per_dst.tunnel_endpoint_id
        );
        let tunnel_a = per_dst.tunnel_endpoint_id;

        let (flow, per_flow) = (10_000u16..12_000u16)
            .find_map(|sport| {
                let candidate = ecmp_flow_v4(dst, sport, 5201);
                let res = match table_opt {
                    Some(t) => {
                        crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
                            &forwarding,
                            &neighbors,
                            candidate.dst_ip,
                            &candidate.forward_key,
                            t,
                        )
                    }
                    None => {
                        crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                            &forwarding,
                            &neighbors,
                            candidate.dst_ip,
                            &candidate.forward_key,
                        )
                    }
                }
                .resolution;
                (res.disposition == ForwardingDisposition::ForwardCandidate
                    && res.tunnel_endpoint_id != 0
                    && res.tunnel_endpoint_id != tunnel_a)
                    .then_some((candidate, res))
            })
            .expect("must find a 5-tuple whose per-flow ECMP pick differs from per-dst");
        let tunnel_b = per_flow.tunnel_endpoint_id;
        assert_ne!(tunnel_a, tunnel_b);

        let mut stored = decision();
        stored.resolution = per_flow;
        stored.install_table_domain = 0;
        stored.install_table_check = 0;
        let sessions = table_with_session(&flow, 7, None);
        let pkt = crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            dst,
            flow.forward_key.src_port,
            5201,
            crate::tcp_flags::TCP_ACK,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );

        assert!(
            revalidate_static_pbr_route_on_session_hit(
                &forwarding,
                &neighbors,
                &sessions,
                &flow.forward_key,
                &flow,
                &pkt,
                meta(LAN_IFINDEX as u32, 0, false),
                Some(TEST_LAN_ZONE_ID),
                stored,
                false,
            )
            .is_none(),
            "#19215 ({table_name}): steady-state 2-tunnel ECMP flow pinned to tunnel {tunnel_b} \
             (per-dst={tunnel_a}) must stay pinned, not revoke"
        );

        // Removing tunnel B from the ECMP group must still revoke onto tunnel A.
        let surviving_nh = if tunnel_a == 824 {
            "@gr-0/0/0.0"
        } else {
            "@gr-0/0/0.1"
        };
        let forwarding_after_removal = build_forwarding_state(&snapshot_with_ecmp_tunnels_19215(
            table_name,
            vec![surviving_nh],
            with_pbr,
        ));
        let revoked = revalidate_static_pbr_route_on_session_hit(
            &forwarding_after_removal,
            &neighbors,
            &sessions,
            &flow.forward_key,
            &flow,
            &pkt,
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            stored,
            false,
        )
        .expect("removing the pinned tunnel B must revoke the session");
        assert_eq!(revoked.revoked_key.as_ref(), Some(&flow.forward_key));
        assert_eq!(revoked.resolution.tunnel_endpoint_id, tunnel_a);

        // For the PBR table case, retargeting PBR to green (native) must still revoke.
        if with_pbr {
            let mut snap_retarget = snapshot_with_ecmp_tunnels_19215(
                "blue.inet.0",
                vec!["@gr-0/0/0.0", "@gr-0/0/0.1"],
                false,
            );
            snap_retarget.forwarding_tables.push("green.inet.0".into());
            let mut term = pbr_term("pbr-route", "5201", "accept");
            term.routing_instance = "green".into();
            snap_retarget.filters = vec![FirewallFilterSnapshot {
                name: "edge-in".into(),
                family: "inet".into(),
                terms: vec![term],
                ..Default::default()
            }];
            for iface in snap_retarget.interfaces.iter_mut() {
                if iface.ifindex == LAN_IFINDEX {
                    iface.filter_input_v4 = "edge-in".into();
                }
            }
            snap_retarget.interfaces.push(InterfaceSnapshot {
                name: "green0".into(),
                zone: "lan".into(),
                routing_instance: "green".into(),
                linux_name: "green0".into(),
                ifindex: 102,
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.251.0.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            });
            snap_retarget.routes.push(crate::RouteSnapshot {
                reject: false,
                cluster_terminal: false,
                table: "green.inet.0".into(),
                family: "inet".into(),
                destination: "198.51.100.0/24".into(),
                next_hop_weights: vec![],
                next_hops: vec!["172.16.80.1@reth0.80".into()],
                discard: false,
                next_table: String::new(),
                preference: 0,
                rule_priority: 0,
                mtu: 0,
                next_table_route: false,
            });
            let forwarding_retarget = build_forwarding_state(&snap_retarget);
            let retargeted = revalidate_static_pbr_route_on_session_hit(
                &forwarding_retarget,
                &neighbors,
                &sessions,
                &flow.forward_key,
                &flow,
                &pkt,
                meta(LAN_IFINDEX as u32, 0, false),
                Some(TEST_LAN_ZONE_ID),
                stored,
                false,
            )
            .expect("retargeting PBR from blue to green (native) must still revoke");
            assert_eq!(retargeted.revoked_key.as_ref(), Some(&flow.forward_key));
            assert_eq!(retargeted.resolution.tunnel_endpoint_id, 0);
        }
    }
}

/// #19215 (b): mixed direct+tunnel equal-cost ECMP where per-dst picks the
/// direct member (tunnel_endpoint_id == 0) while per-flow picks the tunnel
/// member (tunnel_endpoint_id == 824). Packet-2 revalidation must stay pinned
/// on tunnel 824, and removing the tunnel member must still revoke to direct.
#[test]
fn mixed_direct_and_tunnel_ecmp_pin_uses_per_flow_hash_19215() {
    let forwarding = build_forwarding_state(&snapshot_with_ecmp_tunnels_19215(
        "inet.0",
        vec!["172.16.80.1@reth0.80", "@gr-0/0/0.0"],
        false,
    ));
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    let dst = (10u8..=250u8)
        .find_map(|octet| {
            let ip = Ipv4Addr::new(198, 51, 100, octet);
            let res = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
                &forwarding,
                &neighbors,
                IpAddr::V4(ip),
                None,
            )
            .resolution;
            (res.disposition == ForwardingDisposition::ForwardCandidate
                && res.tunnel_endpoint_id == 0)
                .then_some(ip)
        })
        .expect("must find a destination where per-dst picks the direct ECMP member");

    let (flow, per_flow) = (10_000u16..12_000u16)
        .find_map(|sport| {
            let candidate = ecmp_flow_v4(dst, sport, 5201);
            let res = crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                &forwarding,
                &neighbors,
                candidate.dst_ip,
                &candidate.forward_key,
            )
            .resolution;
            (res.disposition == ForwardingDisposition::ForwardCandidate
                && res.tunnel_endpoint_id == 824)
                .then_some((candidate, res))
        })
        .expect("must find a 5-tuple where per-flow picks tunnel 824 in mixed ECMP");

    let mut stored = decision();
    stored.resolution = per_flow;
    stored.install_table_domain = 0;
    stored.install_table_check = 0;
    let sessions = table_with_session(&flow, 7, None);
    let pkt = crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        dst,
        flow.forward_key.src_port,
        5201,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );

    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &flow.forward_key,
            &flow,
            &pkt,
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            stored,
            false,
        )
        .is_none(),
        "#19215: mixed direct+tunnel ECMP flow pinned to tunnel 824 must not revoke when \
         per-dst picks direct"
    );

    let forwarding_direct_only = build_forwarding_state(&snapshot_with_ecmp_tunnels_19215(
        "inet.0",
        vec!["172.16.80.1@reth0.80"],
        false,
    ));
    let revoked = revalidate_static_pbr_route_on_session_hit(
        &forwarding_direct_only,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &pkt,
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        stored,
        false,
    )
    .expect("removing the tunnel member from mixed ECMP must revoke onto direct");
    assert_eq!(revoked.revoked_key.as_ref(), Some(&flow.forward_key));
    assert_eq!(revoked.resolution.tunnel_endpoint_id, 0);
}

/// #19215 (c): translated (DNAT) 2-tunnel ECMP miss + packet-2 hit alignment.
/// Drives a real DNAT TCP SYN (miss) and TCP ACK (hit) through
/// `poll_binding_process_descriptor`, verifying both that the translated miss
/// selects the per-flow tunnel B (not per-dst tunnel A) and that packet-2
/// revalidation stays pinned without revoking the session.
#[test]
fn dnat_dual_tunnel_ecmp_miss_and_hit_revalidation_agree_19215() {
    use std::sync::atomic::AtomicU32;

    let vip = Ipv4Addr::new(192, 0, 2, 50);
    let translated_dst = Ipv4Addr::new(198, 51, 100, 200);
    let src_ip = Ipv4Addr::new(10, 0, 61, 102);

    let mut snapshot = crate::afxdp::test_fixtures::nat_snapshot();
    snapshot.source_nat_rules.clear();
    snapshot.generation = 7;
    snapshot.fib_generation = 9;
    push_gre_underlay_10630(&mut snapshot);
    push_second_gre_10630(&mut snapshot);
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == 77 || iface.ifindex == 78 {
            iface.redundancy_group = 1;
            iface.egress_zone = "wan".into();
        }
    }
    for ep in snapshot.tunnel_endpoints.iter_mut() {
        if ep.id == 824 || ep.id == 825 {
            ep.redundancy_group = 1;
        }
    }
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "198.51.100.0/24".into(),
        next_hop_weights: vec![],
        next_hops: vec!["@gr-0/0/0.0".into(), "@gr-0/0/0.1".into()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    snapshot
        .destination_nat_rules
        .push(crate::DestinationNATRuleSnapshot {
            name: "dnat-tunnel-ecmp".into(),
            from_zone: "lan".into(),
            destination_address: "192.0.2.50".into(),
            destination_port: 5201,
            protocol: "tcp".into(),
            pool_address: "198.51.100.200".into(),
            pool_port: 5201,
            ..Default::default()
        });
    let forwarding = build_forwarding_state(&snapshot);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    let per_dst = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        IpAddr::V4(translated_dst),
        None,
    )
    .resolution;
    assert_eq!(per_dst.disposition, ForwardingDisposition::ForwardCandidate);
    let tunnel_a = per_dst.tunnel_endpoint_id;
    assert!(matches!(tunnel_a, 824 | 825));

    let (wire_flow, per_flow) = (10_000u16..12_000u16)
        .find_map(|sport| {
            let candidate = ecmp_flow_v4(vip, sport, 5201);
            let res = crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                &forwarding,
                &neighbors,
                IpAddr::V4(translated_dst),
                &candidate.forward_key,
            )
            .resolution;
            (res.disposition == ForwardingDisposition::ForwardCandidate
                && res.tunnel_endpoint_id != 0
                && res.tunnel_endpoint_id != tunnel_a)
                .then_some((candidate, res))
        })
        .expect("must find a DNAT wire 5-tuple whose per-flow ECMP pick differs from per-dst");
    let tunnel_b = per_flow.tunnel_endpoint_id;
    assert_ne!(tunnel_a, tunnel_b);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, LAN_IFINDEX, 0);
    binding.interface = std::sync::Arc::<str>::from("reth1.0");
    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&binding));
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = crate::afxdp::tests_support::txn_ha_state();
    let shared_sessions = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_nat_sessions = std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions =
        std::sync::Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = std::sync::Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
        std::collections::BTreeMap::new(),
    ));
    let recent_exceptions = std::sync::Arc::new(std::sync::Mutex::new(ExceptionEventRing::new()));
    let last_resolution = std::sync::Arc::new(std::sync::Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let pptp_control =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &pptp_control,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding: &forwarding,
        ha_state: &ha_state,
        forwarding_active_rgs: &*crate::afxdp::EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        slow_path: None,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        event_stream: None,
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };

    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    let mut screen = ScreenState::new();
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();

    let drive = |binding: &mut BindingWorker,
                 sessions: &mut SessionTable,
                 screen: &mut ScreenState,
                 tcp_flags: u8,
                 now_ns: u64,
                 slot: usize| {
        let frame_bytes = crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4(
            src_ip,
            vip,
            wire_flow.forward_key.src_port,
            5201,
            tcp_flags,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let frame_offset = 128 + slot * 512;
        let meta_offset = frame_offset - meta_len;
        let pkt_meta = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: meta_len as u16,
            ingress_ifindex: LAN_IFINDEX as u32,
            l3_offset: 14,
            l4_offset: 34,
            payload_offset: 54,
            pkt_len: frame_bytes.len() as u16,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            tcp_flags,
            config_generation: 7,
            fib_generation: 9,
            ..UserspaceDpMeta::default()
        };
        let meta_bytes = unsafe {
            std::slice::from_raw_parts((&pkt_meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
        };
        unsafe {
            binding
                .umem
                .area()
                .slice_mut_unchecked(meta_offset, meta_len)
                .expect("meta slice")
                .copy_from_slice(meta_bytes);
            binding
                .umem
                .area()
                .slice_mut_unchecked(frame_offset, frame_bytes.len())
                .expect("frame slice")
                .copy_from_slice(&frame_bytes);
        }
        binding.xsk.rx.push_for_test(XdpDesc {
            addr: frame_offset as u64,
            len: frame_bytes.len() as u32,
            options: 0,
        });
        let mut batch = BatchCounters::default();
        let mut dbg = DebugPollCounters::default();
        let mut telemetry = TelemetryContext {
            dbg: &mut dbg,
            counters: &mut batch,
        };
        crate::afxdp::poll_binding_process_descriptor(
            binding,
            0,
            &area_handle,
            1,
            sessions,
            screen,
            ValidationState {
                snapshot_installed: true,
                config_generation: 7,
                fib_generation: 9,
                neighbor_generation: 0,
            },
            now_ns,
            now_ns / 1_000_000_000,
            0,
            0,
            -1,
            -1,
            &worker_ctx,
            &mut telemetry,
        );
        (batch, dbg)
    };

    // Packet 1 (TCP SYN miss): translated miss must install per-flow tunnel B.
    let (_batch1, dbg1) = drive(
        &mut binding,
        &mut sessions,
        &mut screen,
        crate::tcp_flags::TCP_SYN,
        123_000_000_000,
        0,
    );
    assert_eq!(dbg1.session_miss, 1, "packet 1 must take session-miss path");
    let installed = sessions
        .lookup(&wire_flow.forward_key, 123_500_000_000, 0)
        .unwrap_or_else(|| {
            panic!(
                "DNAT miss must install forward session (rx={} miss={} create={} tx={} deny={} no_route={} local={} missing_neigh={})",
                dbg1.rx,
                dbg1.session_miss,
                dbg1.session_create,
                dbg1.tx,
                dbg1.policy_deny,
                dbg1.no_route,
                dbg1.local,
                dbg1.missing_neigh
            )
        });
    assert_eq!(
        installed.decision.nat.rewrite_dst,
        Some(IpAddr::V4(translated_dst)),
        "installed session must carry DNAT rewrite_dst"
    );
    assert_eq!(
        installed.decision.resolution.tunnel_endpoint_id, tunnel_b,
        "#19215: translated DNAT miss must pick per-flow tunnel {tunnel_b}, not per-dst {tunnel_a}"
    );

    // Direct helper check on the installed translated decision: must stay pinned.
    let ack_frame = crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4(
        src_ip,
        vip,
        wire_flow.forward_key.src_port,
        5201,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &wire_flow.forward_key,
            &wire_flow,
            &ack_frame,
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            installed.decision,
            false,
        )
        .is_none(),
        "#19215: translated DNAT 2-tunnel ECMP hit must stay pinned on tunnel {tunnel_b}"
    );

    // Packet 2 (TCP ACK hit): real poll loop must hit and preserve the session.
    let (_batch2, dbg2) = drive(
        &mut binding,
        &mut sessions,
        &mut screen,
        crate::tcp_flags::TCP_ACK,
        123_600_000_000,
        1,
    );
    assert_eq!(
        dbg2.session_hit, 1,
        "packet 2 must hit installed DNAT session"
    );
    assert_eq!(
        dbg2.policy_deny, 0,
        "#19215: packet 2 must not be discarded by tunneled pin revalidation"
    );
    let survived = sessions
        .lookup(&wire_flow.forward_key, 123_700_000_000, 0)
        .expect("#19215: DNAT session must survive packet-2 revalidation");
    assert_eq!(survived.decision.resolution.tunnel_endpoint_id, tunnel_b);
}

/// #19215 sibling: non-tunneled PBR table transition (`filter.rs:1255-1276`) must
/// also re-select ECMP members with the per-flow hash instead of per-dst.
#[test]
fn non_tunneled_pbr_transition_uses_per_flow_ecmp_hash_19215() {
    let dst = Ipv4Addr::new(198, 51, 100, 200);
    let mut snapshot = policy_deny_snapshot();
    snapshot.forwarding_tables.push("green.inet.0".into());
    let mut term = pbr_term("pbr-route", "5201", "accept");
    term.routing_instance = "green".into();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![term],
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == LAN_IFINDEX {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "green0".into(),
        zone: "lan".into(),
        routing_instance: "green".into(),
        linux_name: "green0".into(),
        ifindex: 102,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.251.0.1/24".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-0.80".into(),
        ifindex: 12,
        family: "inet".into(),
        ip: "172.16.80.1".into(),
        mac: "00:11:22:33:44:55".into(),
        state: "reachable".into(),
        router: true,
        link_local: false,
    });
    snapshot.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-0.80".into(),
        ifindex: 12,
        family: "inet".into(),
        ip: "172.16.80.2".into(),
        mac: "00:11:22:33:44:66".into(),
        state: "reachable".into(),
        router: true,
        link_local: false,
    });
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "green.inet.0".into(),
        family: "inet".into(),
        destination: "198.51.100.0/24".into(),
        next_hop_weights: vec![],
        next_hops: vec!["172.16.80.1@reth0.80".into(), "172.16.80.2@reth0.80".into()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    let forwarding = build_forwarding_state(&snapshot);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    let per_dst = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        IpAddr::V4(dst),
        Some("green.inet.0"),
    )
    .resolution;
    assert_eq!(per_dst.disposition, ForwardingDisposition::ForwardCandidate);
    let gw_a = per_dst.next_hop.expect("per-dst gateway");

    let (flow, per_flow) = (10_000u16..12_000u16)
        .find_map(|sport| {
            let candidate = ecmp_flow_v4(dst, sport, 5201);
            let res =
                crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
                    &forwarding,
                    &neighbors,
                    candidate.dst_ip,
                    &candidate.forward_key,
                    "green.inet.0",
                )
                .resolution;
            (res.disposition == ForwardingDisposition::ForwardCandidate
                && res.next_hop.is_some()
                && res.next_hop != Some(gw_a))
                .then_some((candidate, res))
        })
        .expect("must find a 5-tuple whose per-flow ECMP gateway differs from per-dst");
    let gw_b = per_flow.next_hop.expect("per-flow gateway");
    assert_ne!(gw_a, gw_b);

    let (blue_domain, blue_check) = crate::session::install_table_identity("blue");
    let mut stored = decision();
    stored.install_table_domain = blue_domain;
    stored.install_table_check = blue_check;
    let sessions = table_with_session(&flow, 7, None);
    let pkt = crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        dst,
        flow.forward_key.src_port,
        5201,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );

    let route = revalidate_static_pbr_route_on_session_hit(
        &forwarding,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &pkt,
        meta(LAN_IFINDEX as u32, 0, false),
        Some(TEST_LAN_ZONE_ID),
        stored,
        false,
    )
    .expect("blue->green PBR transition must return a route transition");
    assert_eq!(route.revoked_key.as_ref(), Some(&flow.forward_key));
    assert_eq!(
        route.resolution.next_hop,
        Some(gw_b),
        "#19215: non-tunneled PBR transition must select per-flow ECMP gateway {gw_b}, not per-dst {gw_a}"
    );
}

/// #19215 fold (MAJOR-1): on an SNAT forward-wire alias hit (`K_wire != K_canon`),
/// `revalidate_static_pbr_route_on_session_hit` must hash `&canonical_key`
/// (`K_canon`), not `&flow.forward_key` (`K_wire`), so the pin matches the
/// session's miss-time / synced canonical hash.
#[test]
fn snat_forward_wire_alias_dual_tunnel_ecmp_stays_pinned_19215() {
    let dst = Ipv4Addr::new(198, 51, 100, 200);
    let forwarding = build_forwarding_state(&snapshot_with_ecmp_tunnels_19215(
        "inet.0",
        vec!["@gr-0/0/0.0", "@gr-0/0/0.1"],
        false,
    ));
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    let (canon_flow, canon_res, wire_flow, wire_res) = (10_000u16..12_000u16)
        .find_map(|sport| {
            let canon = ecmp_flow_v4(dst, sport, 5201);
            let c_res =
                crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                    &forwarding,
                    &neighbors,
                    canon.dst_ip,
                    &canon.forward_key,
                )
                .resolution;
            if c_res.disposition != ForwardingDisposition::ForwardCandidate
                || c_res.tunnel_endpoint_id == 0
            {
                return None;
            }
            let wire_src = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
            let wire = SessionFlow {
                src_ip: wire_src,
                dst_ip: IpAddr::V4(dst),
                forward_key: SessionKey {
                    src_ip: wire_src,
                    src_port: 40_001,
                    ..canon.forward_key.clone()
                },
            };
            let w_res =
                crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                    &forwarding,
                    &neighbors,
                    wire.dst_ip,
                    &wire.forward_key,
                )
                .resolution;
            (w_res.disposition == ForwardingDisposition::ForwardCandidate
                && w_res.tunnel_endpoint_id != 0
                && w_res.tunnel_endpoint_id != c_res.tunnel_endpoint_id)
                .then_some((canon, c_res, wire, w_res))
        })
        .expect("must find K_canon and post-SNAT K_wire that hash to different tunnels");
    assert_ne!(canon_res.tunnel_endpoint_id, wire_res.tunnel_endpoint_id);

    let mut stored = decision();
    stored.resolution = canon_res;
    stored.nat.rewrite_src = Some(wire_flow.src_ip);
    stored.nat.rewrite_src_port = Some(wire_flow.forward_key.src_port);
    stored.install_table_domain = 0;
    stored.install_table_check = 0;

    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    assert!(sessions.install_with_protocol_with_origin(
        canon_flow.forward_key.clone(),
        stored,
        metadata(),
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));

    let pkt = crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(172, 16, 80, 8),
        dst,
        wire_flow.forward_key.src_port,
        5201,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );

    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &canon_flow.forward_key,
            &wire_flow,
            &pkt,
            meta(LAN_IFINDEX as u32, 0, false),
            Some(TEST_LAN_ZONE_ID),
            stored,
            false,
        )
        .is_none(),
        "#19215 MAJOR-1: SNAT forward-wire alias hit must hash K_canon (tunnel {}), not K_wire (tunnel {})",
        canon_res.tunnel_endpoint_id,
        wire_res.tunnel_endpoint_id,
    );
}

/// #19215 fold (MAJOR-2): on an HA fabric-ingress `FabricRedirect` session
/// hitting local 2-tunnel ECMP, `reresolve_stored_session` and
/// `revalidate_static_pbr_route_on_session_hit` must both select per-flow
/// tunnel B rather than rewriting to per-dst tunnel A and revoking on the same
/// packet.
#[test]
fn fabric_ingress_dual_tunnel_ecmp_reresolve_and_pin_agree_19215() {
    let dst = Ipv4Addr::new(198, 51, 100, 200);
    let mut snapshot = crate::afxdp::test_fixtures::nat_snapshot_with_fabric();
    snapshot.source_nat_rules.clear();
    push_gre_underlay_10630(&mut snapshot);
    push_second_gre_10630(&mut snapshot);
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == 77 || iface.ifindex == 78 {
            iface.redundancy_group = 1;
            iface.egress_zone = "wan".into();
        }
    }
    for ep in snapshot.tunnel_endpoints.iter_mut() {
        if ep.id == 824 || ep.id == 825 {
            ep.redundancy_group = 1;
        }
    }
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "198.51.100.0/24".into(),
        next_hop_weights: vec![],
        next_hops: vec!["@gr-0/0/0.0".into(), "@gr-0/0/0.1".into()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    let forwarding = build_forwarding_state(&snapshot);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let ha_state = crate::afxdp::tests_support::txn_ha_state();

    let per_dst = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        IpAddr::V4(dst),
        None,
    )
    .resolution;
    assert_eq!(per_dst.disposition, ForwardingDisposition::ForwardCandidate);
    let tunnel_a = per_dst.tunnel_endpoint_id;
    assert!(matches!(tunnel_a, 824 | 825));

    let (flow, per_flow) = (10_000u16..12_000u16)
        .find_map(|sport| {
            let candidate = ecmp_flow_v4(dst, sport, 5201);
            let res = crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                &forwarding,
                &neighbors,
                candidate.dst_ip,
                &candidate.forward_key,
            )
            .resolution;
            (res.disposition == ForwardingDisposition::ForwardCandidate
                && res.tunnel_endpoint_id != 0
                && res.tunnel_endpoint_id != tunnel_a)
                .then_some((candidate, res))
        })
        .expect("must find a 5-tuple whose per-flow ECMP tunnel differs from per-dst");
    let tunnel_b = per_flow.tunnel_endpoint_id;
    assert_ne!(tunnel_a, tunnel_b);

    let fabric_redirect = ForwardingResolution {
        disposition: ForwardingDisposition::FabricRedirect,
        local_ifindex: 0,
        egress_ifindex: 101,
        tx_ifindex: 21,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2))),
        neighbor_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
        src_mac: Some([0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 1500,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    let mut stored = decision();
    stored.resolution = fabric_redirect;
    stored.install_table_domain = 0;
    stored.install_table_check = 0;
    let mut stored_meta = metadata();
    stored_meta.fabric_ingress = true;
    stored_meta.owner_rg_id = 1;

    let reresolved = crate::afxdp::session_glue::reresolve_stored_session(
        &forwarding,
        &ha_state,
        &neighbors,
        123,
        &stored,
        &stored_meta,
        &flow.forward_key,
        flow.dst_ip,
        fabric_redirect,
        crate::afxdp::session_glue::FabricArrival::Packet {
            fabric_ingress: true,
            fabric_link_ingress: true,
            ingress_ifindex: 21,
            ha_startup_grace_until_secs: 0,
            fabric_adopted: false,
            adopted_recovery: None,
        },
    );
    assert_eq!(
        reresolved.disposition,
        ForwardingDisposition::ForwardCandidate,
        "fabric-ingress re-resolve must resolve locally onto active tunnel ECMP"
    );
    assert_eq!(
        reresolved.tunnel_endpoint_id, tunnel_b,
        "#19215 MAJOR-2: reresolve_stored_session must pick per-flow tunnel {tunnel_b}, not per-dst {tunnel_a}"
    );

    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    let mut updated = stored;
    updated.resolution = reresolved;
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        updated,
        stored_meta,
        SessionOrigin::ForwardFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let pkt = crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        dst,
        flow.forward_key.src_port,
        5201,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &flow.forward_key,
            &flow,
            &pkt,
            meta(21, 0, false),
            Some(TEST_LAN_ZONE_ID),
            updated,
            false,
        )
        .is_none(),
        "#19215 MAJOR-2: pin revalidation must agree with reresolve_stored_session on tunnel {tunnel_b}"
    );
}

/// #19215 fold (MAJOR-3): reverse 2-tunnel ECMP synthesis across all 3 callers
/// (`reverse_session_decision_for_flow`, `build_reverse_session_from_forward_match`,
/// `synthesized_synced_reverse_entry`) must select per-flow tunnel B for the
/// reverse canonical key, and reply packet-1 revalidation must stay pinned.
#[test]
fn reverse_dual_tunnel_ecmp_synthesis_and_pin_agree_19215() {
    let client_ip = Ipv4Addr::new(198, 51, 100, 200);
    let server_ip = Ipv4Addr::new(203, 0, 113, 50);
    let mut snapshot = crate::afxdp::test_fixtures::nat_snapshot();
    snapshot.source_nat_rules.clear();
    push_gre_underlay_10630(&mut snapshot);
    push_second_gre_10630(&mut snapshot);
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == 77 || iface.ifindex == 78 {
            iface.redundancy_group = 1;
            iface.egress_zone = "wan".into();
        }
    }
    for ep in snapshot.tunnel_endpoints.iter_mut() {
        if ep.id == 824 || ep.id == 825 {
            ep.redundancy_group = 1;
        }
    }
    snapshot.routes.push(crate::RouteSnapshot {
        reject: false,
        cluster_terminal: false,
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "198.51.100.0/24".into(),
        next_hop_weights: vec![],
        next_hops: vec!["@gr-0/0/0.0".into(), "@gr-0/0/0.1".into()],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    let forwarding = build_forwarding_state(&snapshot);
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());
    let ha_state = crate::afxdp::tests_support::txn_ha_state();

    let per_dst = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        IpAddr::V4(client_ip),
        None,
    )
    .resolution;
    assert_eq!(per_dst.disposition, ForwardingDisposition::ForwardCandidate);
    let tunnel_a = per_dst.tunnel_endpoint_id;
    assert!(matches!(tunnel_a, 824 | 825));

    let (fwd_flow, rev_key, rev_per_flow) = (10_000u16..12_000u16)
        .find_map(|sport| {
            let fwd = SessionFlow {
                src_ip: IpAddr::V4(client_ip),
                dst_ip: IpAddr::V4(server_ip),
                forward_key: SessionKey {
                    addr_family: libc::AF_INET as u8,
                    protocol: PROTO_TCP,
                    src_ip: IpAddr::V4(client_ip),
                    dst_ip: IpAddr::V4(server_ip),
                    src_port: sport,
                    dst_port: 5201,
                    discriminator: Default::default(),
                    routing_domain: 0,
                },
            };
            let rk = fwd.reverse_key_with_nat(NatDecision::default());
            let res = crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                &forwarding,
                &neighbors,
                IpAddr::V4(client_ip),
                &rk,
            )
            .resolution;
            (res.disposition == ForwardingDisposition::ForwardCandidate
                && res.tunnel_endpoint_id != 0
                && res.tunnel_endpoint_id != tunnel_a)
                .then_some((fwd, rk, res))
        })
        .expect("must find a reverse key whose per-flow ECMP tunnel differs from per-dst");
    let tunnel_b = rev_per_flow.tunnel_endpoint_id;
    assert_ne!(tunnel_a, tunnel_b);

    // Caller 1: reverse_session_decision_for_flow (new-flow session install).
    let (_rev_ctx, rev_decision) = crate::afxdp::shared_ops::reverse_session_decision_for_flow(
        &forwarding,
        &ha_state,
        &neighbors,
        &fwd_flow,
        LAN_IFINDEX,
        0,
        TEST_LAN_ZONE_ID,
        false,
        123,
        false,
        NatDecision::default(),
    );
    assert_eq!(
        rev_decision.resolution.tunnel_endpoint_id, tunnel_b,
        "#19215 MAJOR-3: reverse_session_decision_for_flow must pick per-flow tunnel {tunnel_b}, not per-dst {tunnel_a}"
    );

    // Caller 2: build_reverse_session_from_forward_match (live reverse repair).
    let mut fwd_meta = metadata();
    fwd_meta.owner_rg_id = 1;
    let built = crate::afxdp::shared_ops::build_reverse_session_from_forward_match(
        &forwarding,
        &ha_state,
        &neighbors,
        crate::session::ForwardSessionMatch {
            key: fwd_flow.forward_key.clone(),
            decision: decision(),
            metadata: fwd_meta.clone(),
            forwarding_generation: crate::session::ForwardingGenerationStamp::default(),
            aux: crate::session::SessionLookupAux::unknown(),
            synced_synthesis: false,
        },
        123,
        0,
    );
    assert_eq!(
        built.decision.resolution.tunnel_endpoint_id, tunnel_b,
        "#19215 MAJOR-3: build_reverse_session_from_forward_match must pick per-flow tunnel {tunnel_b}"
    );

    // Caller 3: synthesized_synced_reverse_entry (HA synced reverse prewarm).
    let synced_fwd = SyncedSessionEntry {
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        key: fwd_flow.forward_key.clone(),
        decision: decision(),
        metadata: fwd_meta,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_SYN,
        generation: 1,
        session_id: 1,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 1,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        source_nat_static: None,
    };
    let synced_rev = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        &forwarding,
        &ha_state,
        &neighbors,
        &synced_fwd,
        123,
    )
    .expect("synced reverse entry must synthesize");
    assert_eq!(
        synced_rev.decision.resolution.tunnel_endpoint_id, tunnel_b,
        "#19215 MAJOR-3: synthesized_synced_reverse_entry must pick per-flow tunnel {tunnel_b}"
    );

    // Reply packet-1 revalidation on the installed reverse entry must stay pinned.
    let mut sessions = SessionTable::new();
    sessions.set_filter_revalidation_gen(7);
    let mut rev_meta = metadata();
    rev_meta.is_reverse = true;
    rev_meta.ingress_ifindex = 12;
    assert!(sessions.install_with_protocol_with_origin(
        rev_key.clone(),
        rev_decision,
        rev_meta,
        SessionOrigin::ReverseFlow,
        1_000,
        PROTO_TCP,
        0,
    ));
    let rev_flow = SessionFlow {
        src_ip: rev_key.src_ip,
        dst_ip: rev_key.dst_ip,
        forward_key: rev_key.clone(),
    };
    let reply_pkt = crate::afxdp::tests_support::build_txn_tcp_syn_frame_v4(
        server_ip,
        client_ip,
        5201,
        fwd_flow.forward_key.src_port,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &rev_key,
            &rev_flow,
            &reply_pkt,
            meta(12, 80, false),
            Some(TEST_WAN_ZONE_ID),
            rev_decision,
            true,
        )
        .is_none(),
        "#19215 MAJOR-3: reverse packet-1 revalidation must stay pinned on tunnel {tunnel_b}"
    );
}

/// #19215: IPv6 parity for 2-tunnel equal-cost ECMP pin + revocation.
#[test]
fn ipv6_dual_tunnel_ecmp_pin_uses_per_flow_hash_and_revokes_19215() {
    let dst = Ipv6Addr::new(0x2001, 0x0db8, 0, 0x80, 0, 0, 0, 0x200);
    let src = Ipv6Addr::new(0x2001, 0x0db8, 0, 0x61, 0, 0, 0, 0x102);

    let build_v6_snapshot = |next_hops: Vec<&str>| {
        let mut snapshot = policy_deny_snapshot();
        push_gre_underlay_10630(&mut snapshot);
        push_second_gre_10630(&mut snapshot);
        for iface in snapshot.interfaces.iter_mut() {
            if iface.ifindex == 77 {
                iface.addresses.push(InterfaceAddressSnapshot {
                    family: "inet6".into(),
                    address: "2001:db8:ff00::1/126".into(),
                    ..Default::default()
                });
            } else if iface.ifindex == 78 {
                iface.addresses.push(InterfaceAddressSnapshot {
                    family: "inet6".into(),
                    address: "2001:db8:ff00::5/126".into(),
                    ..Default::default()
                });
            }
        }
        snapshot.routes.push(crate::RouteSnapshot {
            reject: false,
            cluster_terminal: false,
            table: "inet6.0".into(),
            family: "inet6".into(),
            destination: "2001:db8:0:80::/64".into(),
            next_hop_weights: vec![],
            next_hops: next_hops.into_iter().map(String::from).collect(),
            discard: false,
            next_table: String::new(),
            preference: 0,
            rule_priority: 0,
            mtu: 0,
            next_table_route: false,
        });
        snapshot
    };

    let forwarding = build_forwarding_state(&build_v6_snapshot(vec!["@gr-0/0/0.0", "@gr-0/0/0.1"]));
    let neighbors = std::sync::Arc::new(ShardedNeighborMap::new());

    let per_dst = crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &neighbors,
        IpAddr::V6(dst),
        None,
    )
    .resolution;
    assert_eq!(per_dst.disposition, ForwardingDisposition::ForwardCandidate);
    let tunnel_a = per_dst.tunnel_endpoint_id;
    assert!(matches!(tunnel_a, 824 | 825));

    let (flow, per_flow) = (10_000u16..12_000u16)
        .find_map(|sport| {
            let candidate = SessionFlow {
                src_ip: IpAddr::V6(src),
                dst_ip: IpAddr::V6(dst),
                forward_key: SessionKey {
                    addr_family: libc::AF_INET6 as u8,
                    protocol: PROTO_TCP,
                    src_ip: IpAddr::V6(src),
                    dst_ip: IpAddr::V6(dst),
                    src_port: sport,
                    dst_port: 5201,
                    discriminator: Default::default(),
                    routing_domain: 0,
                },
            };
            let res = crate::afxdp::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                &forwarding,
                &neighbors,
                candidate.dst_ip,
                &candidate.forward_key,
            )
            .resolution;
            (res.disposition == ForwardingDisposition::ForwardCandidate
                && res.tunnel_endpoint_id != 0
                && res.tunnel_endpoint_id != tunnel_a)
                .then_some((candidate, res))
        })
        .expect("must find an IPv6 5-tuple whose per-flow ECMP tunnel differs from per-dst");
    let tunnel_b = per_flow.tunnel_endpoint_id;
    assert_ne!(tunnel_a, tunnel_b);

    let mut stored = decision();
    stored.resolution = per_flow;
    stored.install_table_domain = 0;
    stored.install_table_check = 0;
    let sessions = table_with_session(&flow, 7, None);
    let pkt = crate::afxdp::tests_support::build_txn_tcp_frame_v6(
        src,
        dst,
        flow.forward_key.src_port,
        5201,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );

    assert!(
        revalidate_static_pbr_route_on_session_hit(
            &forwarding,
            &neighbors,
            &sessions,
            &flow.forward_key,
            &flow,
            &pkt,
            meta(LAN_IFINDEX as u32, 0, true),
            Some(TEST_LAN_ZONE_ID),
            stored,
            false,
        )
        .is_none(),
        "#19215: IPv6 2-tunnel ECMP flow pinned to tunnel {tunnel_b} (per-dst={tunnel_a}) must stay pinned"
    );

    let surviving_nh = if tunnel_a == 824 {
        "@gr-0/0/0.0"
    } else {
        "@gr-0/0/0.1"
    };
    let forwarding_after_removal = build_forwarding_state(&build_v6_snapshot(vec![surviving_nh]));
    let revoked = revalidate_static_pbr_route_on_session_hit(
        &forwarding_after_removal,
        &neighbors,
        &sessions,
        &flow.forward_key,
        &flow,
        &pkt,
        meta(LAN_IFINDEX as u32, 0, true),
        Some(TEST_LAN_ZONE_ID),
        stored,
        false,
    )
    .expect("removing pinned IPv6 tunnel B must revoke onto tunnel A");
    assert_eq!(revoked.revoked_key.as_ref(), Some(&flow.forward_key));
    assert_eq!(revoked.resolution.tunnel_endpoint_id, tunnel_a);
}
