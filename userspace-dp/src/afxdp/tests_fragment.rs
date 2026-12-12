// IPv4/IPv6 fragment handling, output-filter fragment semantics, and fabric queue-hash.
//
// Split out of afxdp/tests.rs (#4840) as a sibling `#[path]` test module
// loaded from afxdp/mod.rs. Pure code motion: every #[test] fn is moved
// verbatim; shared test-support helpers live in afxdp/tests_support.rs.
#![allow(unused_imports)]

use super::test_fixtures::*;
use super::tests_support::*;
use super::worker::WorkerTxPipeline;
use super::*;
use crate::test_zone_ids::*;
use crate::xsk_ffi::IfInfo;
use crate::{
    ClassOfServiceSnapshot, CoSDSCPClassifierEntrySnapshot, CoSDSCPClassifierSnapshot,
    CoSForwardingClassSnapshot, CoSIEEE8021ClassifierEntrySnapshot, CoSIEEE8021ClassifierSnapshot,
    CoSSchedulerMapEntrySnapshot, CoSSchedulerMapSnapshot, CoSSchedulerSnapshot,
    DestinationNATRuleSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot,
    InterfaceAddressSnapshot, NeighborSnapshot, PolicyRuleSnapshot, RouteSnapshot,
    SourceNATRuleSnapshot, StaticNATRuleSnapshot, ThreeColorPolicerSnapshot, ZoneSnapshot,
};
use crate::{NatAppTermWire, NatPortRangeWire};

#[test]
fn non_first_fragment_v4_not_dropped_by_port_matching_output_filter() {
    // payload at the post-IP offset spells src=33333 dst=443 — exactly what
    // the buggy meta fallback would parse as the discarded web port.
    let payload = [0x82, 0x35, 0x01, 0xbb, 0, 0, 0, 0];
    let frame = eth_ipv4_frag_frame(0x0001, &payload, crate::afxdp::tests_support::TEST_LAN_MAC); // non-first (offset != 0)
    let forwarding = wan_drop_443_forwarding();
    let ingress_ident = frag_test_ingress_ident();
    let decision = frag_test_decision();
    let meta = frag_test_meta(14);
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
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

    let req = build_live_forward_request_from_frame(
        &WorkerBindingLookup::default(),
        2,
        &ingress_ident,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        &frame,
        meta,
        &decision,
        &forwarding,
        None, // flowless — the #2344 fragment case
        None,
        false,
        123,
        Some(&event_handle),
        None,
        None,
        None,
        // #5606: non-NAT64 test flow — no reverse info.
        None,
    );

    let req = req.expect(
        "a non-first fragment must NOT be dropped by a port-matching output filter \
         (gate routes it to the None flow_key default-queue path)",
    );
    assert_eq!(
        req.flow_key, None,
        "fragment TX selection must use no flow_key (no payload-derived ports)"
    );
    assert_eq!(
        req.expected_ports, None,
        "fragment must not carry payload-derived expected ports"
    );
}

// #14239: production-caller parity for the flowless native-fragment ingress
// protocol. The #14214 regression hand-supplied the resolved protocol; the
// frame-derived cell in cos_classify_tests covers the derivation + shared
// callee. This cell drives the IMMEDIATE caller
// `build_live_forward_request_from_frame` itself with a real non-first
// fragment whose meta carries SHIM_PROTO_FRAGMENT_NO_L4, so reverting either
// the derivation or this caller's wiring (passing None / the sentinel key as
// `flowless_ingress`) turns it RED: the TCP-scoped input policer would not
// match and the request would be built instead of dropped.
#[test]
fn h18_14239_live_forward_fragment_uses_frame_derived_ingress_protocol() {
    // Ingress reth1.0 (101, parent 5) input filter: TCP-scoped, tiny
    // three-color policer (RED -> discard), fc EF + dscp 46. Egress reth0.0
    // (202) is the CoS interface. Mirrors h18_input_l3_policer_snapshot in
    // cos_classify_tests (not visible from this module).
    let forwarding = build_forwarding_state(&ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "reth1.0".into(),
                ifindex: 101,
                parent_ifindex: 5,
                vlan_id: 0,
                hardware_addr: "02:bf:72:00:61:01".into(),
                filter_input_v4: "in-l3-pol".into(),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "reth0.0".into(),
                ifindex: 202,
                hardware_addr: "02:bf:72:00:80:08".into(),
                cos_shaping_rate_bytes_per_sec: 10_000_000,
                cos_shaping_burst_bytes: 256_000,
                cos_scheduler_map: "wan-map".into(),
                ..Default::default()
            },
        ],
        filters: vec![FirewallFilterSnapshot {
            name: "in-l3-pol".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "metered".into(),
                source_addresses: vec!["10.0.61.0/24".into()],
                protocols: vec!["tcp".into()],
                action: "accept".into(),
                policer: "trickle".into(),
                forwarding_class: "expedited-forwarding".into(),
                dscp_rewrite: Some(46),
                ..Default::default()
            }],
            ..Default::default()
        }],
        three_color_policers: vec![ThreeColorPolicerSnapshot {
            name: "trickle".into(),
            mode: "single-rate".into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 1,
            peak_or_excess_burst_bytes: 1,
            then_action: "discard".into(),
            ..Default::default()
        }],
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![
                CoSForwardingClassSnapshot { name: "best-effort".into(), queue: 0 },
                CoSForwardingClassSnapshot { name: "expedited-forwarding".into(), queue: 1 },
            ],
            schedulers: vec![
                CoSSchedulerSnapshot {
                    name: "be-sched".into(),
                    transmit_rate_bytes: 4_000_000,
                    priority: "low".into(),
                    buffer_size_bytes: 128_000,
                    ..Default::default()
                },
                CoSSchedulerSnapshot {
                    name: "ef-sched".into(),
                    transmit_rate_bytes: 6_000_000,
                    priority: "strict-high".into(),
                    buffer_size_bytes: 64_000,
                    ..Default::default()
                },
            ],
            scheduler_maps: vec![CoSSchedulerMapSnapshot {
                name: "wan-map".into(),
                entries: vec![
                    CoSSchedulerMapEntrySnapshot {
                        forwarding_class: "best-effort".into(),
                        scheduler: "be-sched".into(),
                    },
                    CoSSchedulerMapEntrySnapshot {
                        forwarding_class: "expedited-forwarding".into(),
                        scheduler: "ef-sched".into(),
                    },
                ],
            }],
            ..Default::default()
        }),
        ..Default::default()
    });
    let ingress_ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: 5,
    };
    let decision = SessionDecision { resolution: ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 202,
        tx_ifindex: 202,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))),
        neighbor_mac: Some([0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]),
        src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }, nat: NatDecision::default(), install_table_domain: 0, install_table_check: 0 };

    // Real non-first fragment: IP Protocol byte = TCP, src 10.0.61.100 ->
    // dst 172.16.80.200 (eth_ipv4_frag_frame). Meta carries the sentinel.
    let frame = eth_ipv4_frag_frame(0x0001, &[0; 8], TEST_LAN_MAC);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 5,
        addr_family: libc::AF_INET as u8,
        protocol: crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
        pkt_len: frame.len() as u16,
        l3_offset: 14,
        l4_offset: 34,
        flow_src_addr: [10, 0, 61, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        flow_dst_addr: [172, 16, 80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ..UserspaceDpMeta::default()
    };
    let req = build_live_forward_request_from_frame(
        &WorkerBindingLookup::default(),
        0,
        &ingress_ident,
        XdpDesc { addr: 0, len: frame.len() as u32, options: 0 },
        &frame,
        meta,
        &decision,
        &forwarding,
        None,
        None,
        false,
        1_000_000_000,
        None,
        None,
        None,
        None,
        None,
    );
    assert!(
        req.is_none(),
        "#14239: immediate caller must drop the TCP fragment via the frame-derived ingress policer"
    );

    // Negative control: same frame with Protocol=UDP. The derived ingress
    // protocol is UDP, the TCP-scoped term does not match, and the caller
    // must build the request on the EF queue with the input dscp absent
    // (no policer drop, no EF classification from the TCP term).
    let mut udp_frame = frame.clone();
    udp_frame[23] = PROTO_UDP;
    let udp_req = build_live_forward_request_from_frame(
        &WorkerBindingLookup::default(),
        0,
        &ingress_ident,
        XdpDesc { addr: 0, len: udp_frame.len() as u32, options: 0 },
        &udp_frame,
        meta,
        &decision,
        &forwarding,
        None,
        None,
        false,
        1_000_000_000,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("#14239: UDP fragment must not be dropped by the TCP-scoped policer");
    assert_ne!(
        udp_req.cos_queue_id,
        Some(1),
        "#14239: UDP fragment must not take the TCP term's EF queue"
    );
}

#[test]
fn control_icmp_v4_installs_no_synthesized_tx_flow_key() {
    // #3290 (TX/CoS side): a permitted ICMPv4 control packet (Time-Exceeded)
    // whose shim metadata carries a hostile pseudo-port (0xBEEF) must NOT
    // propagate a synthesized flow key into TX selection / CoS output-filter
    // evaluation. The forward_request meta-fallback gate mirrors the
    // conntrack-side parse_session_flow_from_bytes verdict (the primary flow is
    // None for these packets). Reverting the gate makes the fallback synthesize
    // a meta-keyed flow with src_port=0xBEEF -> req.flow_key becomes Some -> RED.
    let frame = eth_ipv4_icmp_frame(11); // Time-Exceeded
    let forwarding = wan_drop_443_forwarding();
    let ingress_ident = frag_test_ingress_ident();
    let decision = frag_test_decision();
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 10,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        pkt_len: frame.len() as u16,
        l3_offset: 14,
        l4_offset: 34,
        flow_src_port: 0xBEEF,
        flow_dst_port: 0,
        flow_src_addr: [10, 0, 61, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        flow_dst_addr: [172, 16, 80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ..UserspaceDpMeta::default()
    };
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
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

    let req = build_live_forward_request_from_frame(
        &WorkerBindingLookup::default(),
        2,
        &ingress_ident,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        &frame,
        meta,
        &decision,
        &forwarding,
        None, // primary flow is None (conntrack-side #3290 gate)
        None,
        false,
        123,
        Some(&event_handle),
        None,
        None,
        None,
        // #5606: non-NAT64 test flow — no reverse info.
        None,
    )
    .expect("control ICMP must still forward (TCP-only output filter does not match)");

    assert_eq!(
        req.flow_key, None,
        "#3290: a control ICMP packet must not synthesize a metadata-derived TX flow key"
    );
}

#[test]
fn slack_tcp_v4_installs_no_synthesized_tx_flow_key_9894() {
    // #9894 (GPT-3, immediate path): short total_len=20 + 4 slack bytes
    // spelling (33333, 443), with a complete shim-style stamped tuple at a
    // realistic l4_offset=34. Conntrack yields None (fast-path gate); the TX
    // meta-fallback must mirror that verdict — not resurrect the phantom
    // tuple into flow_key / expected_ports / CoS output-filter evaluation.
    // The wan_drop_443 egress filter DISCARDS TCP dst 443, so any
    // phantom-port evaluation drops the request (req None). Reverting the
    // forward_request arm synthesizes Some((33333, 443)) -> the filter drops
    // -> expect RED; reverting only the authoritative_forward_ports gate
    // leaves expected_ports Some -> assert RED.
    let mut frame = eth_ipv4_frag_frame(
        0x0000,
        &[0x82, 0x35, 0x01, 0xbb],
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    frame[16] = 0x00;
    frame[17] = 20; // total_len=20: the 4 port bytes are slack, not datagram
    assert_eq!(&frame[34..38], &[0x82, 0x35, 0x01, 0xbb]);
    let forwarding = wan_drop_443_forwarding();
    let ingress_ident = frag_test_ingress_ident();
    let decision = frag_test_decision();
    let mut meta = frag_test_meta(14);
    meta.l4_offset = 34; // realistic shim stamp: L4 points at the slack bytes
    meta.pkt_len = frame.len() as u16;
    // Conntrack side first: the production parse must refuse (chain link —
    // the TX arm mirrors this verdict rather than re-deciding it).
    assert_eq!(
        parse_session_flow_from_bytes(&frame, meta),
        None,
        "precondition: the slack tuple must be flowless on the parse side"
    );
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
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

    let req = build_live_forward_request_from_frame(
        &WorkerBindingLookup::default(),
        2,
        &ingress_ident,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        &frame,
        meta,
        &decision,
        &forwarding,
        None, // primary flow is None (conntrack-side #9894 gate, pinned above)
        None,
        false,
        123,
        Some(&event_handle),
        None,
        None,
        None,
        // #5606: non-NAT64 test flow — no reverse info.
        None,
    )
    .expect("slack TCP must still forward (phantom 443 must not match the output filter)");

    assert_eq!(
        req.flow_key, None,
        "#9894: a slack-ports packet must not synthesize a metadata-derived TX flow key"
    );
    assert_eq!(
        req.expected_ports, None,
        "#9894: a slack-ports packet must not carry phantom expected ports"
    );
}

#[test]
fn flowless_non_fragmented_tcp_still_hits_port_matching_output_filter() {
    // Same meta (dst port 443) but a FIRST/atomic fragment (offset 0) — a
    // real L4 header, so the gate must NOT fire and the meta fallback's
    // ports must drive the discard. Proves we did not over-gate every None
    // flow to the default queue. (#9894: l4_offset is set to the realistic
    // 34 — total 28 covers [34,38), so the declared-end gate genuinely
    // passes here rather than passing vacuously on l4=0.)
    let payload = [0x82, 0x35, 0x01, 0xbb, 0, 0, 0, 0];
    let frame = eth_ipv4_frag_frame(0x0000, &payload, crate::afxdp::tests_support::TEST_LAN_MAC); // atomic (offset 0)
    let forwarding = wan_drop_443_forwarding();
    let ingress_ident = frag_test_ingress_ident();
    let decision = frag_test_decision();
    let mut meta = frag_test_meta(14);
    meta.l4_offset = 34;
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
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

    let req = build_live_forward_request_from_frame(
        &WorkerBindingLookup::default(),
        2,
        &ingress_ident,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        &frame,
        meta,
        &decision,
        &forwarding,
        None, // flowless, but a real L4 header (not a fragment)
        None,
        false,
        123,
        Some(&event_handle),
        None,
        None,
        None,
        // #5606: non-NAT64 test flow — no reverse info.
        None,
    );

    assert!(
        req.is_none(),
        "a flowless NON-fragmented TCP packet to dst 443 must still be dropped \
         by the port-matching terminal output filter (gate must not over-suppress)"
    );
}

#[test]
fn fabric_queue_hash_non_first_fragment_is_port_independent_3tuple() {
    // Two non-first fragments of one datagram differ only in payload bytes
    // (the fictitious "ports"); the fabric hash must be identical so they
    // bind the same fabric target (no cross-chassis reordering).
    let mut meta_a = frag_test_meta(14);
    meta_a.flow_src_port = 1111;
    meta_a.flow_dst_port = 2222;
    let mut meta_b = meta_a;
    meta_b.flow_src_port = 40000; // different payload bytes
    meta_b.flow_dst_port = 50000;

    let h_a = fabric_queue_hash(None, Some((1111, 2222)), meta_a, true);
    let h_b = fabric_queue_hash(None, Some((40000, 50000)), meta_b, true);
    assert_eq!(
        h_a, h_b,
        "fragment fabric hash must be port-independent (3-tuple: src/dst/proto)"
    );

    // The 3-tuple still distinguishes different src/dst/proto.
    let mut meta_c = meta_a;
    meta_c.flow_dst_addr[3] = 201; // different dst IP
    let h_c = fabric_queue_hash(None, Some((1111, 2222)), meta_c, true);
    assert_ne!(h_a, h_c, "fragment fabric hash must depend on dst address");

    let mut meta_d = meta_a;
    meta_d.protocol = PROTO_UDP;
    let h_d = fabric_queue_hash(None, Some((1111, 2222)), meta_d, true);
    assert_ne!(h_a, h_d, "fragment fabric hash must depend on protocol");

    // And the non-fragment (ported) path is still port-sensitive — proves
    // the gate flag, not a blanket change, drives the new behavior.
    let h_ported_a = fabric_queue_hash(None, Some((1111, 2222)), meta_a, false);
    let h_ported_b = fabric_queue_hash(None, Some((40000, 50000)), meta_b, false);
    assert_ne!(
        h_ported_a, h_ported_b,
        "non-fragment fabric hash must remain port-sensitive"
    );
}

// ---- #3291: flowless / non-first-fragment transit ENFORCEMENT ------------
//
// A non-first IPv4 fragment is flowless (#2344: its post-IP bytes are payload,
// never L4 ports). Before #3291 the flowless transit arm ran only
// resolve_forwarding (+ HA + fabric) and forwarded the fragment whenever a route
// existed — so a `deny-all` zone pair, an interface input filter, and PBR
// (`then routing-instance`) all silently no-op'd on fragments (fail-open). These
// tests push a real non-first fragment through poll_binding_process_descriptor
// and pin the gate that now applies zone policy + input filter + PBR. Reverting
// the gate flips the deny / input-filter / PBR cases from drop back to forward,
// turning the asserts RED.

#[test]
fn flowless_non_first_fragment_transit_dropped_by_deny_all_3291() {
    // lan->wan is denied (default-deny; only dmz->wan permitted). A non-first
    // fragment from lan toward a routed wan dst must be DROPPED by zone policy.
    // RED-on-revert: the flowless arm used to forward it (dbg.forward == 1,
    // dbg.policy_deny == 0).
    let mut snapshot = policy_deny_snapshot();
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let frame = frag_v4_transit_frame(crate::afxdp::tests_support::TEST_LAN_MAC);
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        frag_v4_transit_meta(),
        true,
    );

    assert_eq!(
        dbg.policy_deny, 1,
        "#3291: a deny-all zone pair must DROP a flowless non-first fragment"
    );
    assert_eq!(
        dbg.forward, 0,
        "#3291: the fragment must NOT forward under deny-all (RED on revert)"
    );
}

#[test]
fn flowless_non_first_fragment_transit_permitted_by_any_policy_3291() {
    // An address/`application any` permit for lan->wan must still FORWARD a
    // non-first fragment — the gate must not over-block legitimate flowless
    // forwarding.
    let mut snapshot = policy_deny_snapshot();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "permit-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }];
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let frame = frag_v4_transit_frame(crate::afxdp::tests_support::TEST_LAN_MAC);
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        frag_v4_transit_meta(),
        true,
    );

    assert_eq!(
        dbg.policy_deny, 0,
        "#3291: an `application any` permit must not deny the fragment"
    );
    assert_eq!(
        dbg.forward, 1,
        "#3291: a permitted non-first fragment must still forward (no over-gating)"
    );
}

/// eth(14) + IPv4(20, proto=UDP) + UDP(8). `frag_off` carries the IPv4
/// flags+offset word (0x2000 => MF, offset 0 == first fragment; 0x0001 =>
/// offset 1 == non-first). `id` is the 16-bit IPv4 Identification shared by
/// every fragment of one datagram. src 10.0.61.100 (lan) -> dst 172.16.80.200
/// (wan), matching `frag_transit_wan_neighbor`.
fn udp_frag_frame_5689(frag_off: u16, id: u16) -> Vec<u8> {
    let mut f = crate::afxdp::tests_support::TEST_LAN_MAC.to_vec();
    f.extend_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, 0x08, 0x00]);
    // For a first fragment the 8 bytes at l4 are a real UDP header (sport
    // 33333, dport 443); for a non-first fragment they are payload (never read
    // as ports — the fragment is flowless per #2344).
    let udp = [0x82, 0x35, 0x01, 0xbb, 0x00, 0x08, 0x00, 0x00];
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    let total = (20 + udp.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[4..6].copy_from_slice(&id.to_be_bytes());
    ip[6..8].copy_from_slice(&frag_off.to_be_bytes());
    ip[8] = 64; // ttl
    ip[9] = PROTO_UDP;
    ip[12..16].copy_from_slice(&[10, 0, 61, 100]); // src (lan)
    ip[16..20].copy_from_slice(&[172, 16, 80, 200]); // dst (wan)
    f.extend_from_slice(&ip);
    f.extend_from_slice(&udp);
    f
}

/// Three-fragment SNAT train with fragmentable byte ranges [0,16), [16,32),
/// and [32,40). The first fragment keeps a real UDP header; non-first
/// fragments carry only opaque payload.
fn udp_frag_range_frame_17720(frag_off: u16, id: u16, payload_len: usize) -> Vec<u8> {
    let mut frame = udp_frag_frame_5689(frag_off, id);
    frame.truncate(34); // Ethernet + IPv4 header.
    let total_len = 20 + payload_len;
    frame[16..18].copy_from_slice(&(total_len as u16).to_be_bytes());
    let mut payload = vec![0u8; payload_len];
    if frag_off & 0x1FFF == 0 {
        payload[..8].copy_from_slice(&[
            0x82, 0x35, 0x01, 0xBB, // ports 33333 -> 443
            0x00, 0x28, 0x00, 0x00, // UDP length 40; checksum omitted in fixture
        ]);
    }
    frame.extend_from_slice(&payload);
    frame
}

fn udp_frag_meta_5689() -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24, // reth1.0 (lan)
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        pkt_len: 42,
        l3_offset: 14,
        l4_offset: 34,
        flow_src_port: 33333,
        flow_dst_port: 443,
        flow_src_addr: [10, 0, 61, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        flow_dst_addr: [172, 16, 80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

fn udp_native_frag_meta_5689() -> UserspaceDpMeta {
    let mut meta = udp_frag_meta_5689();
    meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
    meta.flow_src_port = 0;
    meta.flow_dst_port = 0;
    meta
}

fn udp_decapped_frag_meta_5689() -> UserspaceDpMeta {
    let mut meta = udp_frag_meta_5689();
    meta.flow_src_port = 0;
    meta.flow_dst_port = 0;
    meta
}

/// #10130: reply-side interface-SNAT fragment with no L4 header. The
/// destination is the public address assigned to the WAN interface, so the
/// flowless resolver selects LocalDelivery rather than ForwardCandidate.
fn udp_reply_frag_frame_10130(frag_off: u16, id: u16) -> Vec<u8> {
    let mut f = vec![
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, 0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, 0x08, 0x00,
    ];
    let udp_or_payload = [0x01, 0xbb, 0x82, 0x35, 0x00, 0x08, 0x00, 0x00];
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    let total = (20 + udp_or_payload.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[4..6].copy_from_slice(&id.to_be_bytes());
    ip[6..8].copy_from_slice(&frag_off.to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_UDP;
    ip[12..16].copy_from_slice(&[172, 16, 80, 200]);
    ip[16..20].copy_from_slice(&[172, 16, 80, 8]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(&udp_or_payload);
    f
}

#[test]
fn flowless_non_first_fragment_inherits_ordinary_snat_translation_5689() {
    // #5689: a non-first fragment of an ORDINARY-NAT (interface SNAT lan->wan)
    // flow must inherit the first fragment's translation on the flowless arm
    // (address-only L3 rewrite) instead of being forwarded UNTRANSLATED. Before
    // this fix only NAT64 had a fragment association; an ordinary-NAT/NPT
    // non-first fragment resolved `NatDecision::default()` and leaked out with
    // the untranslated internal source.
    //
    // The FIRST fragment (offset 0, MF=1) runs the full cold path: it is
    // permitted, interface-SNAT'd to the wan interface IP (172.16.80.8), a
    // session is installed, AND the ordinary-NAT fragment association is
    // installed. The NON-first fragment (offset 1, same IPv4 id) is flowless;
    // the flowless arm consults the association and inherits the SNAT decision.
    //
    // RED-on-revert: reverting the install (cold-path) OR the flowless consult
    // makes the non-first fragment resolve `NatDecision::default()` ->
    // `nat_applied_none == 1`, `nat_applied_snat == 0` (forwarded untranslated).
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    // (1) FIRST fragment: MF=1, offset 0, id 0xbeef. Seeds the session, applies
    //     interface SNAT, and installs the ordinary-NAT fragment association.
    let first = udp_frag_frame_5689(0x2000, 0xbeef);
    let (_b1, dbg1) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &first,
        udp_frag_meta_5689(),
        true,
    );
    assert_eq!(
        dbg1.nat_applied_snat, 1,
        "#5689: the SNAT'd first fragment must translate (source -> wan IP)"
    );
    assert_eq!(
        forwarding.nat64.frag_assoc.len(),
        1,
        "#5689: the first fragment must install exactly one ordinary-NAT association"
    );

    // (2) NON-first fragment: offset 1, SAME id 0xbeef -> flowless -> consult
    //     the association installed above and inherit the SNAT translation.
    let non_first = udp_frag_frame_5689(0x0001, 0xbeef);
    let (_b2, dbg2) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &non_first,
        udp_frag_meta_5689(),
        true,
    );
    assert_eq!(
        dbg2.forward, 1,
        "#5689: the non-first fragment must forward"
    );
    assert_eq!(
        dbg2.nat_applied_snat, 1,
        "#5689: the non-first fragment must INHERIT the SNAT translation (RED on revert)"
    );
    assert_eq!(
        dbg2.nat_applied_none, 0,
        "#5689: the non-first fragment must NOT be forwarded untranslated"
    );
}

// #17720: exercise the ordinary-NAT consult path with actual fragment trains.
// RED on revert: releasing every MF=0 consult drops the reordered middle; not
// recording successful consult ranges leaves the completed train resident.
#[test]
fn ordinary_snat_fragment_coverage_is_arrival_order_independent_17720() {
    let run = |id: u16, tail_first: bool| {
        let mut snapshot = policy_deny_snapshot();
        snapshot.default_policy = "permit".to_string();
        snapshot.policies.clear();
        snapshot.neighbors = vec![frag_transit_wan_neighbor()];
        snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
            name: "snat-lan-wan".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            interface_mode: true,
            ..Default::default()
        }];
        let forwarding = build_forwarding_state(&snapshot);
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("reth1.0");
        let mut sessions = SessionTable::new();
        let ha_state = BTreeMap::new();

        let first = udp_frag_range_frame_17720(0x2000, id, 16);
        let mut first_meta = udp_frag_meta_5689();
        first_meta.pkt_len = first.len() as u16;
        let (_batch, first_dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &first,
            first_meta,
            true,
        );
        assert_eq!(first_dbg.forward, 1, "the admitted head must forward");
        assert_eq!(first_dbg.nat_applied_snat, 1, "the head must be SNAT-translated");
        assert_eq!(forwarding.nat64.frag_assoc.len(), 1);

        let order = if tail_first {
            [("tail", 0x0004, 8, 1), ("middle", 0x2002, 16, 0)]
        } else {
            [("middle", 0x2002, 16, 1), ("tail", 0x0004, 8, 0)]
        };
        for (name, frag_off, payload_len, expected_len) in order {
            let fragment = udp_frag_range_frame_17720(frag_off, id, payload_len);
            let mut meta = udp_native_frag_meta_5689();
            meta.pkt_len = fragment.len() as u16;
            let (batch, dbg) = txn_run_descriptor_checked(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha_state,
                &fragment,
                meta,
                true,
            );
            assert_eq!(dbg.forward, 1, "the {name} fragment must inherit the SNAT decision");
            assert_eq!(dbg.nat_applied_snat, 1, "the {name} fragment must be translated");
            assert_eq!(batch.nat_frag_untranslated_dropped, 0);
            assert_eq!(
                forwarding.nat64.frag_assoc.len(),
                expected_len,
                "association state after {name} in tail_first={tail_first}"
            );
        }
    };

    run(0x1772, true); // head, tail, middle retains the association for the middle
    run(0x1773, false); // head, middle, tail releases only after completion
}

fn plain_fragment_policy_snapshot_11412(
    action: &str,
    default_policy: &str,
) -> ConfigSnapshot {
    let application = "udp-443-11412";
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = default_policy.to_string();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "plain-fragment-udp-443-11412".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec![application.to_string()],
        application_terms: vec![crate::protocol::PolicyApplicationSnapshot {
            name: application.to_string(),
            protocol: "udp".to_string(),
            source_port: String::new(),
            destination_port: "443".to_string(),
            icmp_type: None,
            icmp_code: None,
            inactivity_timeout: None,
        }],
        action: action.to_string(),
        ..Default::default()
    }];
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    snapshot
}

#[test]
fn plain_forward_three_fragment_port_permit_inherits_session_11412() {
    let forwarding =
        build_forwarding_state(&plain_fragment_policy_snapshot_11412("permit", "deny"));
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    let first = udp_frag_frame_5689(0x2000, 0x1141);
    let (_b1, dbg1) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &first,
        udp_frag_meta_5689(),
        true,
    );
    assert_eq!(dbg1.forward, 1, "the permitted first fragment must forward");
    assert_eq!(
        sessions.len(),
        2,
        "the first fragment must install the forward/reverse session pair"
    );
    assert_eq!(
        forwarding.nat64.frag_assoc.len(),
        1,
        "a plain-forward first fragment must install one authority-keyed association"
    );

    for (name, offset) in [("middle", 0x2001), ("last", 0x0002)] {
        let fragment = udp_frag_frame_5689(offset, 0x1141);
        let (_batch, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &fragment,
            udp_native_frag_meta_5689(),
            true,
        );
        assert_eq!(dbg.forward, 1, "the {name} fragment must inherit the permit");
        assert_eq!(
            dbg.nat_applied_none, 1,
            "the {name} fragment must inherit a no-NAT decision"
        );
        assert_eq!(
            dbg.policy_deny, 0,
            "the {name} fragment must not fall through to default-deny"
        );
    }
}

#[test]
fn plain_forward_three_fragment_port_deny_control_11412() {
    let forwarding =
        build_forwarding_state(&plain_fragment_policy_snapshot_11412("deny", "permit"));
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    let first = udp_frag_frame_5689(0x2000, 0x1142);
    let (_b1, dbg1) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &first,
        udp_frag_meta_5689(),
        true,
    );
    assert_eq!(dbg1.forward, 0, "the denied first fragment must not forward");
    assert!(dbg1.policy_deny >= 1, "the port-specific deny must match");
    assert_eq!(sessions.len(), 0, "a denied first fragment must not install a session");
    assert_eq!(
        forwarding.nat64.frag_assoc.len(),
        0,
        "a denied first fragment must not install a fragment association"
    );

    for (name, offset) in [("middle", 0x2001), ("last", 0x0002)] {
        let fragment = udp_frag_frame_5689(offset, 0x1142);
        let (_batch, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &fragment,
            udp_native_frag_meta_5689(),
            true,
        );
        assert_eq!(dbg.forward, 0, "the {name} fragment must remain denied");
        assert_eq!(
            dbg.policy_deny, 1,
            "the {name} fragment must preserve the skipped port-deny control"
        );
    }
}

/// #10130: a reordered interface-SNAT reply tail must be rejected even when
/// its destination resolves to LocalDelivery. Without the session-gated L3
/// reverse discriminator this packet reaches host-inbound handling as a plain
/// fragment and can escape untranslated.
#[test]
fn flowless_interface_snat_reply_tail_is_session_gated_10130() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let mut binding_lan = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding_lan.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    // Establish the live forward interface-SNAT session.
    let first = udp_frag_frame_5689(0x2000, 0xbeef);
    let (_batch_first, dbg_first) = txn_run_descriptor_checked(
        &mut binding_lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &first,
        udp_frag_meta_5689(),
        true,
    );
    assert_eq!(dbg_first.nat_applied_snat, 1);
    assert_eq!(
        sessions.len(),
        2,
        "#10130: the forward SNAT flow and reverse companion are live"
    );

    // The reply tail uses a fresh identification, so no reverse fragment
    // association exists. Its destination is the local public interface IP.
    let mut binding_wan = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding_wan.interface = Arc::<str>::from("reth0.80");
    let reply_tail = udp_reply_frag_frame_10130(0x0001, 0xcafe);
    let mut reply_meta = UserspaceDpMeta {
        ingress_ifindex: 12,
        // Reply arrives on the tagged WAN unit; the shared meta helper is for unit 0.
        ingress_vlan_id: 80,
        flow_src_port: 0,
        flow_dst_port: 0,
        flow_src_addr: [172, 16, 80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        flow_dst_addr: [172, 16, 80, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ..udp_frag_meta_5689()
    };
    reply_meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
    let (batch_reply, dbg_reply) = txn_run_descriptor_checked(
        &mut binding_wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &reply_tail,
        reply_meta,
        true,
    );
    assert_eq!(
        dbg_reply.forward, 0,
        "#10130: reordered interface-SNAT reply tail must not forward"
    );
    assert_eq!(
        batch_reply.unknown_vlan_dropped, 0,
        "#10130: the tagged WAN reply must pass VLAN validation before session gating"
    );
    assert_eq!(
        batch_reply.nat_frag_untranslated_dropped, 1,
        "#10130: LocalDelivery reply-tail rejection is observable"
    );
}
/// #13926: admitted UDP to an interface-NAT local address must associate its
/// committed first-fragment LocalDelivery decision with the admitted session.
/// A same-datagram tail is then reinjected to the host; an orphan tail remains
/// subject to ordinary flowless host-inbound checks and is denied.
#[test]
fn admitted_interface_nat_udp_fragments_deliver_only_with_admitted_head_13926() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    snapshot
        .zones
        .iter_mut()
        .find(|zone| zone.name == "wan")
        .unwrap()
        .host_inbound_system_services = vec!["dns".to_string()];
    let forwarding = build_forwarding_state(&snapshot);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("reth0.80");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let mut first = udp_reply_frag_frame_10130(0x2000, 0x1392);
    first[34..36].copy_from_slice(&33333u16.to_be_bytes());
    first[36..38].copy_from_slice(&53u16.to_be_bytes());
    let mut meta = UserspaceDpMeta {
        ingress_ifindex: 12,
        ingress_vlan_id: 80,
        flow_src_port: 33333,
        flow_dst_port: 53,
        flow_src_addr: [172, 16, 80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        flow_dst_addr: [172, 16, 80, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ..udp_frag_meta_5689()
    };
    meta.protocol = PROTO_UDP;
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(1500));

    let (_batch_first, dbg_first) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &first,
        meta,
        &reinjector,
    );
    assert_eq!(dbg_first.local, 1, "admitted head must take LocalDelivery");
    assert_eq!(sessions.len(), 1, "LocalDelivery head must create its local session");
    assert_eq!(
        forwarding.nat64.frag_assoc.len(),
        1,
        "admitted LocalDelivery first fragment must publish its session-bound association"
    );

    let tail = udp_reply_frag_frame_10130(0x0001, 0x1392);
    let mut tail_meta = meta;
    tail_meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
    tail_meta.flow_src_port = 0;
    tail_meta.flow_dst_port = 0;
    let (batch_tail, dbg_tail) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &tail,
        tail_meta,
        &reinjector,
    );
    assert_eq!(
        batch_tail.host_inbound_denied_packets, 0,
        "an admitted association tail must not be mistaken for an orphan"
    );
    assert_eq!(dbg_tail.local, 1, "the admitted tail must inherit LocalDelivery");
    assert_eq!(
        binding.live.slow_path_packets.load(Ordering::Relaxed),
        2,
        "both fragments must be delivered through trusted kernel reinjection"
    );

    // Different identification means no first-fragment admission owns this tail.
    let orphan = udp_reply_frag_frame_10130(0x0001, 0x1393);
    let (batch_orphan, dbg_orphan) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &orphan,
        tail_meta,
        &reinjector,
    );
    assert_eq!(dbg_orphan.local, 1, "orphan tail resolves to LocalDelivery before gating");
    assert_eq!(
        batch_orphan.host_inbound_denied_packets, 1,
        "an orphan tail has no L4 port and must fail the configured dns-only host-inbound gate"
    );
    assert_eq!(
        binding.live.slow_path_packets.load(Ordering::Relaxed),
        2,
        "the orphan tail must not be reinjected to the host"
    );
}

/// #8367: on the FLOWLESS TX path under plain SNAT, the egress interface
/// `filter output` must be MATCHED — and its `then log` event ATTRIBUTED —
/// against the POST-NAT (on-wire) tuple, not the pre-translation one.
///
/// #7656 established that contract, but only for NAT64, where the staleness is
/// a FAMILY change and therefore loud: the wrong-family filter was selected
/// outright. This is the non-NAT64 half. The family is unchanged and only the
/// addresses move, so nothing about the packet looks wrong — a
/// `from source-address <pool>` term simply does not match a packet whose
/// on-wire source IS the pool address, and a `then log` records a source the
/// packet never carried on the wire.
///
/// # The fixture, and why it is shaped this way
///
/// Interface SNAT lan -> wan rewrites 10.0.61.100 to the wan interface address
/// 172.16.80.8. Two fragments of ONE datagram go through:
///
/// * the FIRST fragment has a flow, so it takes the flow-bearing path, which
///   has used the post-NAT wire key since #3642. It is the POSITIVE CONTROL —
///   its `1` proves the term is well-formed, TX-eligible, attached to the
///   interface the packet actually leaves by, and reachable on this fixture, so
///   the flowless value beside it is about the flowless packet and not about a
///   dead fixture.
/// * the NON-FIRST fragment is FLOWLESS (#2344) and inherits the first's SNAT
///   decision through the ordinary-NAT fragment association (#5689/#6095). It
///   is the packet under test.
///
/// The term is ADDRESS-BEARING and its expected value DIFFERS between the two
/// tuples. That is the #7656 fixture warning carried over verbatim: an
/// address-less term fires on whichever tuple the evaluator was handed and
/// cannot distinguish "matched the post-NAT tuple" from "matched the pre-NAT
/// one". On #7656 a family-only half-fix passed the address-less cell and was
/// caught only by an address-bearing one — and here there is no family signal
/// at all, since both tuples are IPv4.
///
/// # Two sites, and the assertions are split across both
///
/// `forward_request.rs` feeds the post-NAT flowless key to TWO consumers:
/// `resolve_cos_tx_selection_at_prenat` (which decides whether the term MATCHES)
/// and `apply_cos_drop_side_effects` (which decides which tuple the event
/// CARRIES). The event COUNT binds the first; the event's `src_ip` binds the
/// second. Asserting only that a log exists would pass on a record attributed
/// to the wrong tuple, which is the #7656 defect one layer down on this code.
#[test]
fn flowless_snat_egress_output_filter_matches_the_postnat_tuple_8367() {
    // (label, the term's `from source-address`, want_first, want_flowless)
    for (label, term_source, want_first, want_flowless) in [
        // The PRE-NAT source. The packet arrived with it and no longer carries
        // it on the wire, so neither packet may match.
        (
            "pre-NAT source term: the ingress tuple must no longer match",
            "10.0.61.100/32",
            0u64,
            0u64,
        ),
        // The POST-NAT source — the wan interface address interface-SNAT
        // rewrote to. Both packets leave with it, so both must match.
        (
            "post-NAT source term: the on-wire tuple must match",
            "172.16.80.8/32",
            1u64,
            1u64,
        ),
    ] {
        let mut snapshot = policy_deny_snapshot();
        snapshot.default_policy = "permit".to_string();
        snapshot.policies.clear();
        snapshot.neighbors = vec![frag_transit_wan_neighbor()];
        snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
            name: "snat-lan-wan".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            interface_mode: true,
            ..Default::default()
        }];
        // `then accept` + `then log` on the WAN egress: both packets MUST still
        // forward, so a drop can never be mistaken for the property under test.
        snapshot.interfaces[1].filter_output_v4 = "postnat-src".to_string();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "postnat-src".to_string(),
            family: "inet".to_string(),
            terms: vec![FirewallTermSnapshot {
                name: "by-source".to_string(),
                source_addresses: vec![term_source.to_string()],
                source_constrained: true,
                action: "accept".to_string(),
                log: true,
                ..Default::default()
            }],
            ..Default::default()
        }];
        let forwarding = build_forwarding_state(&snapshot);

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("reth1.0");
        let mut sessions = SessionTable::new();
        let ha_state = BTreeMap::new();

        // (1) FIRST fragment (MF=1, offset 0): seeds the session, applies
        //     interface SNAT, installs the ordinary-NAT fragment association.
        //     Both packets use the CAPTURING runner so they share one clock —
        //     mixing runners hands them clocks billions of nanoseconds apart and
        //     the association the first installs is not valid for the second.
        let first = udp_frag_frame_5689(0x2000, 0xbeef);
        let (_b1, dbg1, first_handle, _rx1) = txn_run_descriptor_capturing_events(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &first,
            udp_frag_meta_5689(),
        );
        assert_eq!(dbg1.forward, 1, "{label}: the first fragment must forward");
        assert_eq!(
            dbg1.nat_applied_snat, 1,
            "{label} PREMISE: the first fragment must be SNAT'd, or the post-NAT \
             source term below is being matched against a packet that was never \
             translated"
        );
        assert_eq!(
            first_handle.dataplane_event_stats().filter_log.sent,
            want_first,
            "{label}: flow-bearing first fragment (the positive control)"
        );

        // (2) NON-FIRST fragment (offset 1, same IPv4 id): FLOWLESS. Consults
        //     the association and inherits the SNAT decision, so it leaves with
        //     the same on-wire source as the first fragment.
        let non_first = udp_frag_frame_5689(0x0001, 0xbeef);
        let (_b2, dbg2, second_handle, rx2) = txn_run_descriptor_capturing_events(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &non_first,
            udp_frag_meta_5689(),
        );
        assert_eq!(
            dbg2.forward, 1,
            "{label}: the non-first fragment must forward — the defect under test \
             is a mis-matched filter on a correctly forwarded packet"
        );
        assert_eq!(
            dbg2.nat_applied_snat, 1,
            "{label} PREMISE: the non-first fragment must INHERIT the SNAT \
             translation (#5689). Without this it leaves untranslated and the \
             pre-NAT source would legitimately match"
        );
        assert_eq!(
            second_handle.dataplane_event_stats().filter_log.sent,
            want_flowless,
            "{label}: FLOWLESS non-first fragment. A 0 on the post-NAT arm means \
             the egress output filter is still being MATCHED against the ingress \
             (pre-NAT) tuple — family, addresses and protocol must all come from \
             the synthesized post-NAT wire key (l3_wire_session_flow_from_frame), \
             not from `meta`"
        );

        if want_flowless == 0 {
            continue;
        }
        // The record must carry the POST-NAT addresses. The count above binds
        // the MATCH site; this binds the ATTRIBUTION site, which is a different
        // read of the same key — reverting it alone keeps the count at 1 and
        // logs 10.0.61.100 for a packet that left as 172.16.80.8.
        let event = rx2
            .try_recv()
            .expect("a filter-log event frame must have been queued")
            .decode_dataplane_event()
            .expect("filter-log payload must decode");
        assert_eq!(
            event.kind,
            crate::event_stream::codec::DataplaneEventKind::FilterLog
        );
        assert_eq!(
            event.src_ip,
            "172.16.80.8".parse::<std::net::IpAddr>().expect("src"),
            "{label}: the filter-log record must carry the POST-NAT source the \
             packet actually left with. 10.0.61.100 here is the pre-translation \
             source — a WRONG record rather than a missing one, which is worse \
             for anyone reading logs to reconstruct a flow"
        );
        assert_eq!(
            event.dst_ip,
            "172.16.80.200".parse::<std::net::IpAddr>().expect("dst"),
            "{label}: and the destination, which this SNAT does not translate"
        );
    }
}

#[test]
fn nat_nonfirst_fragment_assoc_miss_fails_closed_6122() {
    // #6122: a NON-first fragment of an ORDINARY-NAT (interface SNAT lan->wan)
    // flow that MISSES the fragment-association cache must be DROPPED
    // fail-closed, NOT forwarded UNTRANSLATED. The miss is exercised the way it
    // happens in production on the reorder / eviction / TTL-straddle /
    // config-generation-bump / never-forwarded-first edges: the non-first
    // fragment reaches the flowless arm with an EMPTY association cache (no
    // first fragment installed one). Before #6122 the flowless default forwarded
    // it with `NatDecision::default()`, leaking the internal source
    // (10.0.61.100) onto the wan wire. #6122 fails closed: the discriminator
    // sees the SNAT rule WOULD translate this flow's L3 identity, so the
    // permitted-but-untranslatable fragment is dropped (the sender retransmits).
    //
    // RED-on-revert: reverting the fail-closed drop makes the fragment forward
    // untranslated -> `dbg.forward == 1`, `dbg.nat_applied_none == 1`,
    // `batch.nat_frag_untranslated_dropped == 0`, tripping all three asserts.
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    // Precondition: the association cache is EMPTY (no first fragment seen), so
    // the flowless consult below is a genuine MISS.
    assert_eq!(
        forwarding.nat64.frag_assoc.len(),
        0,
        "#6122 precondition: no fragment association installed (a pure miss)"
    );

    // NON-first fragment (offset 1, id 0xbeef) arriving WITHOUT its first
    // fragment -> flowless -> association MISS -> #6122 fail-closed drop.
    let non_first = udp_frag_frame_5689(0x0001, 0xbeef);
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &non_first,
        udp_native_frag_meta_5689(),
        true,
    );
    assert_eq!(
        dbg.forward, 0,
        "#6122: a NAT'd non-first fragment that misses the association must NOT forward"
    );
    assert_eq!(
        dbg.nat_applied_none, 0,
        "#6122: the fragment must NOT be forwarded untranslated (no internal-source leak)"
    );
    assert_eq!(
        batch.nat_frag_untranslated_dropped, 1,
        "#6122: the fail-closed drop must be counted (RED on revert)"
    );
}

#[test]
fn app_scoped_snat_nonfirst_fragment_assoc_miss_fails_closed_10675() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-udp-443".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        match_applications: vec![NatAppTermWire {
            protocol: PROTO_UDP as u16,
            ports: vec![NatPortRangeWire {
                low: 443,
                high: 443,
            }],
            src_ports: vec![],
            icmp_type: None,
            icmp_code: None,
        }],
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    assert_eq!(
        forwarding.nat64.frag_assoc.len(),
        0,
        "#10675 precondition: no fragment association installed (a pure miss)"
    );
    for (id, label, meta) in [
        (0xbeef, "native-255", udp_native_frag_meta_5689()),
        (
            0xcafe,
            "decapped-real-protocol",
            udp_decapped_frag_meta_5689(),
        ),
    ] {
        let non_first = udp_frag_frame_5689(0x0001, id);
        let (batch, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &non_first,
            meta,
            true,
        );
        assert_eq!(
            dbg.forward, 0,
            "#10675 {label}: an app-scoped NAT fragment miss must NOT forward"
        );
        assert_eq!(
            dbg.nat_applied_none, 0,
            "#10675 {label}: the fragment must NOT be forwarded untranslated"
        );
        assert_eq!(
            batch.nat_frag_untranslated_dropped, 1,
            "#10675 {label}: the fail-closed drop must be counted"
        );
    }
}

#[test]
fn nat_nonfirst_fragment_assoc_miss_neighbor_miss_drops_not_parked_10660() {
    // #10660 (residual of #6122): the #6122 fail-closed drop above runs only on
    // the ForwardCandidate arm, so a SNAT'd non-first fragment that resolves
    // MissingNeighbor was PARKED with its untranslated default decision and
    // later transmitted with the INTERNAL source on the wire (retry-sweep TX).
    // Same-family NAT fixture as the #6122 cell — empty association cache (a
    // pure miss), and a protocol-scoped UDP SNAT rule whose first fragments
    // would translate — but with the WAN next-hop neighbor UNRESOLVED (neighbors
    // cleared, the #4024 injection), so the flowless miss takes the
    // MissingNeighbor cold path instead of ForwardCandidate. The MissingNeighbor
    // arm must drop it fail-closed at park time, counted on
    // nat_frag_untranslated_dropped, and never buffer it.
    //
    // Native-255 metadata: production non-first fragments carry the shim's
    // SHIM_PROTO_FRAGMENT_NO_L4 sentinel, not the datagram's real protocol
    // (sentinel family, #10674 design). As the fragment's real protocol is
    // unknown, the discriminator must wildcard the protocol-scoped UDP rule
    // without attempting to recover that protocol.
    //
    // RED-on-revert: reverting the MissingNeighbor gate re-parks the tail —
    // nat_frag_untranslated_dropped falls to 0 and pending_neigh holds the
    // untranslated representative (which the retry sweep would TX with src
    // 10.0.61.100 once the neighbor resolves).
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    // Neighbor miss injected: the connected WAN route resolves egress but no
    // MAC, so the flowless miss resolves MissingNeighbor, not ForwardCandidate.
    snapshot.neighbors.clear();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        match_applications: vec![crate::NatAppTermWire {
            protocol: PROTO_UDP as u16,
            ..Default::default()
        }],
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    // Precondition: the association cache is EMPTY (no first fragment seen), so
    // the flowless consult below is a genuine MISS.
    assert_eq!(
        forwarding.nat64.frag_assoc.len(),
        0,
        "#10660 precondition: no fragment association installed (a pure miss)"
    );

    // NON-first fragment (offset 1, id 0xbeef) arriving WITHOUT its first
    // fragment and WITHOUT a resolved next-hop neighbor -> flowless ->
    // association MISS + neighbor MISS -> #10660 fail-closed drop.
    let non_first = udp_frag_frame_5689(0x0001, 0xbeef);
    let mut meta = udp_frag_meta_5689();
    meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &non_first,
        meta,
        true,
    );
    assert_eq!(
        dbg.missing_neigh, 1,
        "#10660 premise: no neighbor for the connected WAN dst must resolve MissingNeighbor"
    );
    assert_eq!(
        dbg.policy_deny, 0,
        "#10660 attribution: the drop is the NAT fail-closed gate, not zone policy"
    );
    assert_eq!(
        dbg.forward, 0,
        "#10660: a NAT'd non-first fragment that misses the association must NOT forward on the neighbor-miss path"
    );
    assert_eq!(
        dbg.nat_applied_none, 0,
        "#10660: the fragment must NOT be forwarded untranslated (no internal-source leak)"
    );
    assert_eq!(
        batch.nat_frag_untranslated_dropped, 1,
        "#10660: the fail-closed drop must be counted (RED on revert: 0)"
    );
    assert!(
        binding.pending_neigh.is_empty(),
        "#10660: the NAT'd miss must NOT be parked for neighbor retry (RED on revert: holds the untranslated representative)"
    );
    assert_eq!(
        sessions.len(),
        0,
        "#10660: a flowless miss seeds no session"
    );
    assert_eq!(
        binding.live.slow_path_packets.load(Ordering::Relaxed),
        0,
        "#10660: the dropped miss must NOT be reinjected to the kernel slow path"
    );
}

#[test]
fn nonnat_nonfirst_fragment_assoc_miss_still_forwards_6122() {
    // #6122 no-regression: a NON-NAT'd (plain-forwarded) non-first fragment that
    // misses the association must STILL forward normally. The #6122 fail-closed
    // drop is scoped to fragments whose flow WOULD be NAT-translated; a plain
    // fragmented flow needs no translation, so dropping it would break ordinary
    // fragmented forwarding. Same topology as the SNAT test above but with NO
    // NAT rule of any kind, so the discriminator finds no matching rule and the
    // fragment forwards untranslated (the correct disposition for a no-NAT flow).
    //
    // Guards against an over-broad fix: reverting the discriminator's NAT-scope
    // gate (dropping EVERY same-family fragment miss) makes `dbg.forward == 0`
    // and `batch.nat_frag_untranslated_dropped == 1`, tripping these asserts.
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    // No source_nat_rules / DNAT / static-NAT / NPTv6 -> a plain (no-NAT) flow.
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    let non_first = udp_frag_frame_5689(0x0001, 0xbeef);
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &non_first,
        udp_native_frag_meta_5689(),
        true,
    );
    assert_eq!(
        dbg.forward, 1,
        "#6122: a plain (no-NAT) non-first fragment must still forward"
    );
    assert_eq!(
        dbg.nat_applied_none, 1,
        "#6122: a plain fragment forwards untranslated (correct — no NAT applies)"
    );
    assert_eq!(
        batch.nat_frag_untranslated_dropped, 0,
        "#6122: a plain fragment must NOT be counted as a NAT'd-fragment drop"
    );
}

#[test]
fn flowless_non_first_fragment_dropped_by_is_fragment_input_filter_3291() {
    // Interface input filter `from is-fragment then discard` on the ingress
    // interface must DROP a non-first fragment. Default-permit policy ensures
    // the drop is the filter's doing, not zone policy. RED-on-revert: the
    // flowless arm never ran the input filter (dbg.forward == 1).
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.interfaces[0].filter_input_v4 = "drop-frags".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "drop-frags".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "frag".to_string(),
            is_fragment: true,
            action: "discard".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let frame = frag_v4_transit_frame(crate::afxdp::tests_support::TEST_LAN_MAC);
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        frag_v4_transit_meta(),
        true,
    );

    assert_eq!(
        dbg.forward, 0,
        "#3291: `from is-fragment then discard` must drop a non-first fragment (RED on revert)"
    );
}

#[test]
fn flowless_protocol_filter_uses_fragment_header_protocol_11338() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.interfaces[0].filter_input_v4 = "drop-udp".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "drop-udp".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "deny-udp".to_string(),
            protocols: vec!["udp".to_string()],
            action: "discard".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    for (id, label, meta, wire_protocol, expected_forward) in [
        (
            0x1067,
            "native-udp",
            udp_native_frag_meta_5689(),
            crate::ip_proto::PROTO_UDP,
            0,
        ),
        (
            0x1068,
            "decapped-udp",
            udp_decapped_frag_meta_5689(),
            crate::ip_proto::PROTO_UDP,
            0,
        ),
        (
            0x1069,
            "native-tcp",
            udp_native_frag_meta_5689(),
            crate::ip_proto::PROTO_TCP,
            1,
        ),
    ] {
        let mut frame = udp_frag_frame_5689(0x0001, id);
        frame[23] = wire_protocol;
        let (_batch, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
        assert_eq!(
            dbg.forward, expected_forward,
            "{label}: a UDP input filter must use the fragment header protocol"
        );
    }
}

#[test]
fn flowless_non_first_fragment_steered_by_pbr_routing_instance_3291() {
    // Firewall-filter PBR `from is-fragment then routing-instance scrub` must
    // steer the fragment's route lookup to the (empty) `scrub` table -> NoRoute.
    // Default-permit policy + a base connected route to 172.16.80.0/24 mean
    // that WITHOUT the gate the fragment forwards via the base table.
    // RED-on-revert: the flowless arm ignored PBR -> base route -> forward.
    //
    // #10467: the userspace route lookup reaches NoRoute in the explicit
    // `scrub` table. That result is terminal at the poll chokepoint; handing
    // the original frame to the kernel would lose the ingress/table identity
    // and allow MAIN to forward it. Ordinary MAIN-table NoRoute keeps its
    // existing slow-path behavior, but a non-default install identity does not.
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.interfaces[0].filter_input_v4 = "frag-to-scrub".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "frag-to-scrub".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "frag".to_string(),
            is_fragment: true,
            action: "accept".to_string(),
            routing_instance: "scrub".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let frame = frag_v4_transit_frame(crate::afxdp::tests_support::TEST_LAN_MAC);
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        frag_v4_transit_meta(),
        true,
    );

    assert_eq!(
        dbg.forward, 0,
        "#3291: PBR `then routing-instance scrub` must steer the fragment to the \
         empty scrub table -> NoRoute -> drop (RED on revert: base-table forward)"
    );
    assert_eq!(
        dbg.no_route, 1,
        "#3291: the PBR-steered fragment resolves NoRoute in the empty scrub table"
    );
    // #10467/#11326: an explicit-table NoRoute reaches the shared reinject
    // boundary only to be counted and terminalized before the TUN enqueue.
    assert_eq!(
        binding.live.slow_path_drops.load(Ordering::Relaxed),
        1,
        "the PBR-steered NoRoute fragment must be counted and must not enqueue"
    );
}

// ---- #9894 (GPT-2): flowless L3 contexts must not spuriously match
// port-constrained input-filter/PBR terms on their 0-substituted ports ----

/// Slack-TCP transit frame: atomic (offset 0, NOT a non-first fragment),
/// total_len=20 with 4 trailing slack bytes spelling (1111, 443).
/// Addrs match the frag-transit fixtures (10.0.61.100 -> 172.16.80.200) so
/// the base table forwards it.
fn slack_tcp_transit_frame_9894() -> Vec<u8> {
    let mut frame = eth_ipv4_frag_frame(
        0x0000,
        &[0x04, 0x57, 0x01, 0xbb],
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    frame[16] = 0x00;
    frame[17] = 20; // total_len=20: the L4 bytes are slack, not datagram
    frame
}

/// Matching shim-style meta: complete stamped tuple (1111, 443) at a
/// realistic l4_offset=34 (pointing at the slack bytes), lan ingress.
fn slack_tcp_transit_meta_9894() -> UserspaceDpMeta {
    let mut meta = frag_v4_transit_meta();
    meta.l4_offset = 34;
    meta.flow_src_port = 1111;
    meta.flow_dst_port = 443;
    meta.pkt_len = 24; // L3 backing length, mirroring the fixture convention
    meta
}

/// Well-formed TCP transit frame with the given ports (20-byte header, SYN,
/// total covers L4) for the real-flow controls.
fn wellformed_tcp_transit_frame_9894(src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x50; // dataofs 5
    tcp[13] = 0x02; // SYN
    eth_ipv4_frag_frame(0x0000, &tcp, crate::afxdp::tests_support::TEST_LAN_MAC)
}

fn wellformed_tcp_transit_meta_9894(src_port: u16, dst_port: u16) -> UserspaceDpMeta {
    let mut meta = frag_v4_transit_meta();
    meta.l4_offset = 34;
    meta.flow_src_port = src_port;
    meta.flow_dst_port = dst_port;
    meta.pkt_len = 40;
    // Match the SYN flag in the frame; otherwise strict TCP session-miss
    // admission drops this real-flow control before the PBR assertion.
    meta.tcp_flags = 0x02;
    meta
}

fn permit_all_with_input_filter_9894(
    filter_name: &str,
    terms: Vec<FirewallTermSnapshot>,
) -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.interfaces[0].filter_input_v4 = filter_name.to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: filter_name.to_string(),
        family: "inet".to_string(),
        terms,
        ..Default::default()
    }];
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    build_forwarding_state(&snapshot)
}

fn run_one_packet_9894(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (u64, u64) {
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        forwarding,
        &ha_state,
        frame,
        meta,
        true,
    );
    (dbg.forward, dbg.no_route)
}

#[test]
fn flowless_slack_tcp_not_steered_by_port_except_pbr_9894() {
    // GPT-2 loop pin: input filter `from { tcp; destination-port-except 22; }
    // then routing-instance scrub`. The flowless slack-TCP packet evaluates
    // PBR on an L3-only context (ports 0/0): without suppression the except
    // term invert-matches the synthetic zero (0 != 22) and steers to the
    // empty scrub table (NoRoute). Post-fix it base-forwards. Reverting the
    // pbr.rs marking flips forward 1 -> 0 / no_route 0 -> 1 -> RED.
    let forwarding = permit_all_with_input_filter_9894(
        "except-to-scrub",
        vec![FirewallTermSnapshot {
            name: "except".to_string(),
            protocols: vec!["tcp".to_string()],
            destination_ports_except: vec!["22".to_string()],
            routing_instance: "scrub".to_string(),
            action: "accept".to_string(),
            ..Default::default()
        }],
    );
    // The flowless shape: base-forwarded, NOT steered.
    let (forward, no_route) = run_one_packet_9894(
        &forwarding,
        &slack_tcp_transit_frame_9894(),
        slack_tcp_transit_meta_9894(),
    );
    assert_eq!(
        forward, 1,
        "flowless slack TCP must base-forward, not steer"
    );
    assert_eq!(no_route, 0);
    // Control 1: a real flow with dst 80 DOES steer (80 != 22 matches) —
    // proves the term steers and suppression is flowless-only.
    let (forward, no_route) = run_one_packet_9894(
        &forwarding,
        &wellformed_tcp_transit_frame_9894(40000, 80),
        wellformed_tcp_transit_meta_9894(40000, 80),
    );
    assert_eq!(forward, 0, "real dst-80 flow must steer to scrub");
    assert_eq!(no_route, 1);
    // Control 2: except semantics intact — dst 22 is excluded, forwards.
    let (forward, no_route) = run_one_packet_9894(
        &forwarding,
        &wellformed_tcp_transit_frame_9894(40000, 22),
        wellformed_tcp_transit_meta_9894(40000, 22),
    );
    assert_eq!(forward, 1, "dst-22 flow is excluded from the steer");
    assert_eq!(no_route, 0);
}

#[test]
fn flowless_slack_tcp_not_dropped_by_port_except_input_filter_9894() {
    // GPT-2 loop pin, input-filter half: `from { tcp;
    // destination-port-except 22; } then discard`. The flowless slack-TCP
    // packet must FORWARD (suppressed); without suppression the except term
    // invert-matches (0,0) and discards. Reverting the poll_descriptor
    // marking flips forward 1 -> 0 -> RED.
    let forwarding = permit_all_with_input_filter_9894(
        "drop-except",
        vec![FirewallTermSnapshot {
            name: "except".to_string(),
            protocols: vec!["tcp".to_string()],
            destination_ports_except: vec!["22".to_string()],
            action: "discard".to_string(),
            ..Default::default()
        }],
    );
    let (forward, _) = run_one_packet_9894(
        &forwarding,
        &slack_tcp_transit_frame_9894(),
        slack_tcp_transit_meta_9894(),
    );
    assert_eq!(
        forward, 1,
        "flowless slack TCP must not match the except term"
    );
    // Control: a real dst-80 flow DOES match and is discarded.
    let (forward, _) = run_one_packet_9894(
        &forwarding,
        &wellformed_tcp_transit_frame_9894(40000, 80),
        wellformed_tcp_transit_meta_9894(40000, 80),
    );
    assert_eq!(forward, 0, "real dst-80 flow must hit the discard term");
}

// ---- #4024: flowless / non-first-fragment MISSING-NEIGHBOR ENFORCEMENT ----
//
// #3291 enforced zone policy on the flowless ForwardCandidate arm but deferred
// MissingNeighbor to "its own cold-path arm" — whose #1913 policy gate is
// `if let Some(flow)` and so never fired for a flowless (flow == None) packet.
// So a flowless fragment whose next-hop neighbor was unresolved fell through to
// the FIB reinject, and a `deny-all` zone pair FAILED OPEN for it (kernel
// forwarded the transit). #4024 adds the flowless (flow == None) policy gate to
// the MissingNeighbor arm. Reverting the gate flips the deny case from a
// policy-deny drop back to a buffered-and-reinjected forward, turning the
// asserts RED.

#[test]
fn flowless_non_first_fragment_missing_neighbor_dropped_by_deny_all_4024() {
    // lan->wan is default-deny (policy_deny_snapshot only permits dmz->wan).
    // With NO neighbor for 172.16.80.200 the connected WAN route resolves but
    // ARP is unresolved -> MissingNeighbor. A flowless (non-first fragment) that
    // hits that cold path MUST be DROPPED by zone policy, not FIB-reinjected.
    // RED-on-revert: the flowless MissingNeighbor arm used to skip the policy
    // gate (dbg.policy_deny == 0) and buffer the frame for retry
    // (pending_neigh not empty) while the trailing chokepoint reinjected it.
    let mut snapshot = policy_deny_snapshot();
    // Empty neighbors => the WAN connected route resolves egress but no MAC =>
    // MissingNeighbor (the cold path under test), not ForwardCandidate.
    snapshot.neighbors.clear();
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let frame = frag_v4_transit_frame(crate::afxdp::tests_support::TEST_LAN_MAC);
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        frag_v4_transit_meta(),
        true,
    );

    assert_eq!(
        dbg.missing_neigh, 1,
        "#4024: no neighbor for the connected WAN dst must resolve MissingNeighbor \
         (the flowless cold path under test)"
    );
    assert_eq!(
        dbg.policy_deny, 1,
        "#4024: a deny-all zone pair must DROP a flowless MissingNeighbor fragment \
         via the policy gate (RED on revert: 0 — flowless skipped the gate)"
    );
    assert!(
        binding.pending_neigh.is_empty(),
        "#4024: a denied flowless MissingNeighbor fragment must NOT be buffered \
         for neighbor retry (RED on revert: buffered before the reinject leak)"
    );
}

#[test]
fn flowless_non_first_fragment_missing_neighbor_permitted_forwards_4024() {
    // An `application any` permit for lan->wan must NOT deny a flowless
    // MissingNeighbor fragment — the gate must not over-block legitimate
    // flowless forwarding. The permitted fragment stays on the cold path
    // (buffered for in-place retry once the neighbor resolves).
    // #11326: the buffered packet is the delivery owner; its duplicate must
    // not be reinjected to q0, where the fence mark would allow a MAIN lookup
    // without the original ingress selectors.
    use crate::slowpath::SlowPathReinjector;

    let mut snapshot = policy_deny_snapshot();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "permit-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }];
    snapshot.neighbors.clear();
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let frame = frag_v4_transit_frame(crate::afxdp::tests_support::TEST_LAN_MAC);
    let meta = frag_v4_transit_meta();
    assert!(crate::afxdp::forwarding::ingress_destination_mac_accepted(
        &forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        &frame,
    ));
    let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
    let (_batch, dbg) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &reinjector,
    );

    assert_eq!(
        dbg.missing_neigh, 1,
        "#4024: the permitted fragment still resolves MissingNeighbor"
    );
    assert_eq!(
        dbg.policy_deny, 0,
        "#4024: an `application any` permit must not deny the flowless fragment"
    );
    assert!(
        !binding.pending_neigh.is_empty(),
        "#4024: a PERMITTED flowless MissingNeighbor fragment must still take the \
         forward/retry path (buffered for neighbor resolution) — no over-gating"
    );
    assert_eq!(binding.live.slow_path_packets.load(Ordering::Relaxed), 0);
    assert_eq!(
        reinjector.test_enqueued_delegated(),
        Vec::<bool>::new(),
        "#11326: the pending frame stays in the userspace retry path instead of \
         reaching the marked adjudicated q0 TUN"
    );
}

// ---- #2364: seeded fabric queue hash ------------------------------------

#[test]
fn fabric_queue_hash_is_stable_within_one_seed() {
    // Intra-process invariant: every fragment/packet of one datagram must
    // pick the same fabric binding, so the hash must be stable for a fixed
    // seed. Pin a seed and demand identical output across repeats.
    let metas = fabric_adversarial_metas(32);
    let seed = 0x0123_4567_89AB_CDEFu64;
    let first: Vec<u64> = metas
        .iter()
        .map(|(m, ports)| fabric_queue_hash_seeded(seed, None, Some(*ports), *m, false))
        .collect();
    for _ in 0..128 {
        let again: Vec<u64> = metas
            .iter()
            .map(|(m, ports)| fabric_queue_hash_seeded(seed, None, Some(*ports), *m, false))
            .collect();
        assert_eq!(
            first, again,
            "fabric_queue_hash must be stable for a fixed seed (no fragment reorder)"
        );
    }
}

#[test]
fn fabric_queue_hash_distribution_depends_on_seed() {
    // Hardening invariant: the fabric queue selection is not an externally
    // probeable pure function of the tuple. Two seeds must produce a
    // different hash distribution for the SAME attacker tuple set, so a
    // flow generator cannot precompute a single-worker pin. With the prior
    // unseeded `seed = meta.protocol` the distribution is seed-independent
    // and this fails — fail-on-revert.
    let metas = fabric_adversarial_metas(64);
    let ref_seed = 0xA5A5_0000_C3C3_FFFFu64;
    let reference: Vec<u64> = metas
        .iter()
        .map(|(m, ports)| fabric_queue_hash_seeded(ref_seed, None, Some(*ports), *m, false))
        .collect();
    let mut diverged = false;
    for seed in 1u64..4096u64 {
        if seed == ref_seed {
            continue;
        }
        let dist: Vec<u64> = metas
            .iter()
            .map(|(m, ports)| fabric_queue_hash_seeded(seed, None, Some(*ports), *m, false))
            .collect();
        if dist != reference {
            diverged = true;
            break;
        }
    }
    assert!(
        diverged,
        "fabric_queue_hash distribution did not change across seeds — \
         hash is seed-independent (unseeded regression, #2364)"
    );
}

#[test]
fn fabric_queue_hash_seed_reshuffles_modular_target_buckets() {
    // The production consumer is `flow_hash % local_fabric_binding_count`.
    // Model that with a small modulus and show the per-flow target bucket
    // assignment changes across seeds — i.e. an attacker who biased all
    // flows onto one fabric worker under a known mapping loses that pin on
    // the next boot's reseed.
    const FABRIC_QUEUES: u64 = 6; // mlx5 VF: 6 combined RX queues → 6 workers
    let metas = fabric_adversarial_metas(96);
    let buckets = |seed: u64| -> Vec<u64> {
        metas
            .iter()
            .map(|(m, ports)| {
                fabric_queue_hash_seeded(seed, None, Some(*ports), *m, false) % FABRIC_QUEUES
            })
            .collect()
    };
    let a = buckets(0xDEAD_BEEF_CAFE_BABE);
    let b = buckets(0xDEAD_BEEF_CAFE_BABE ^ 0xFFFF_FFFF_FFFF_FFFF);
    assert_ne!(
        a, b,
        "modular fabric target assignment is identical across seeds — \
         reseed does not break a precomputed single-worker pin (#2364)"
    );
}

#[test]
fn non_first_fragment_v6_not_dropped_by_port_matching_output_filter() {
    let payload = [0x82, 0x35, 0x01, 0xbb, 0, 0, 0, 0];
    let frame = eth_ipv6_frag_frame(0x0008, &payload); // non-first (offset != 0)
    let forwarding = build_forwarding_state(&ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "reth0.0".into(),
            ifindex: 12,
            hardware_addr: "02:bf:72:00:80:08".into(),
            filter_output_v6: "wan-drop6".into(),
            ..Default::default()
        }],
        filters: vec![FirewallFilterSnapshot {
            name: "wan-drop6".into(),
            family: "inet6".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "discard".into(),
                log: true,
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    });
    let ingress_ident = frag_test_ingress_ident();
    let decision = frag_test_decision();
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 10,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        pkt_len: 80,
        l3_offset: 14,
        flow_src_port: 33333,
        flow_dst_port: 443,
        flow_src_addr: [
            0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0x01, 0x00,
        ],
        flow_dst_addr: [
            0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x00,
        ],
        ..UserspaceDpMeta::default()
    };
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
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

    let req = build_live_forward_request_from_frame(
        &WorkerBindingLookup::default(),
        2,
        &ingress_ident,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        &frame,
        meta,
        &decision,
        &forwarding,
        None,
        None,
        false,
        123,
        Some(&event_handle),
        None,
        None,
        None,
        // #5606: non-NAT64 test flow — no reverse info.
        None,
    );

    let req = req.expect("a non-first IPv6 fragment must NOT be dropped by a port filter");
    assert_eq!(
        req.flow_key, None,
        "v6 fragment TX selection must use no flow_key"
    );
    assert_eq!(
        req.expected_ports, None,
        "v6 fragment must not carry payload ports"
    );
}

#[test]
fn pending_neigh_fragment_buffers_no_flow_key() {
    // Mirrors the poll_descriptor pending-neigh buffer-admission expression
    // (#2357): a buffered packet's stored flow_key later drives
    // resolve_cos_tx_selection_at on flush, so a non-first fragment must
    // store `None` rather than a payload-derived ported tuple. A legitimate
    // flowless TCP packet (real L4 header) keeps its meta-derived flow_key.
    let flow: Option<&SessionFlow> = None;

    // Non-first fragment frame; meta claims a ported tuple (the shim stamps
    // payload bytes). The gate must suppress the meta fallback.
    let frag_frame = eth_ipv4_frag_frame(
        0x0001,
        &[0x82, 0x35, 0x01, 0xbb, 0, 0, 0, 0],
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let frag_meta = frag_test_meta(14);
    let frag_key = flow
        .as_ref()
        .map(|flow| flow.forward_key.clone())
        .or_else(|| {
            if frame_is_non_first_fragment(&frag_frame, frag_meta) {
                None
            } else {
                parse_session_flow_from_meta(frag_meta).map(|flow| flow.forward_key)
            }
        });
    assert_eq!(
        frag_key, None,
        "a buffered non-first fragment must store no flow_key"
    );

    // First/atomic fragment (real L4 header) — same meta — keeps its ports.
    let ok_frame = eth_ipv4_frag_frame(
        0x0000,
        &[0x82, 0x35, 0x01, 0xbb, 0, 0, 0, 0],
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ok_meta = frag_test_meta(14);
    let ok_key = flow
        .as_ref()
        .map(|flow| flow.forward_key.clone())
        .or_else(|| {
            if frame_is_non_first_fragment(&ok_frame, ok_meta) {
                None
            } else {
                parse_session_flow_from_meta(ok_meta).map(|flow| flow.forward_key)
            }
        });
    let ok_key = ok_key.expect("a flowless non-fragmented TCP packet keeps its meta flow_key");
    assert_eq!(
        ok_key.dst_port, 443,
        "legit flowless packet keeps its dst port"
    );
}

// #3534 fail-on-revert: build_forwarding_state must thread the snapshot's
// implicit-default-policy RT_FLOW log selection
// (ConfigSnapshot.default_log_session_init/close) onto PolicyState so the
// default-verdict result can stamp a default-PERMIT session. Reverting the
// forwarding_build/mod.rs assignment leaves the PolicyState flags false and the
// "true" assertions go RED. Additive: an omitted field decodes to false.
#[test]
fn build_forwarding_state_threads_default_policy_log_flags() {
    let state = build_forwarding_state(&ConfigSnapshot {
        default_policy: "permit".into(),
        default_log_session_init: true,
        default_log_session_close: true,
        ..Default::default()
    });
    assert!(
        state.policy.default_log_session_init,
        "default_log_session_init must reach PolicyState from the snapshot"
    );
    assert!(
        state.policy.default_log_session_close,
        "default_log_session_close must reach PolicyState from the snapshot"
    );

    // Omitting the selection leaves both false (the default behaviour).
    let quiet = build_forwarding_state(&ConfigSnapshot {
        default_policy: "permit".into(),
        ..Default::default()
    });
    assert!(!quiet.policy.default_log_session_init);
    assert!(!quiet.policy.default_log_session_close);
}

// #5798 FAIL-ON-REVERT, NON-NAT64 arm: an ORDINARY same-family NAT association
// HIT must also be subject to the per-packet interface INPUT FILTER.
//
// The hit-arm filter block lives on the shared `{ hit }` arm, which serves the
// NAT64 consult and the same-family-or-plain consult. The existing
// `nat64_association_hit_still_runs_interface_input_filter_5798`
// (`tests_nat64_tunnel.rs`) exercises only the NAT64 consult. This test closes
// that gap with an interface-SNAT lan->wan datagram whose non-first fragment
// inherits via `same_family_or_plain_consult_forward_fragment_assoc`.
//
// Why the filter can install AND still catch the non-first fragment (no cache
// seeding needed here): term 1 matches `destination-port 443`, which only the
// FIRST fragment carries — a non-first fragment is flowless, so the hit arm
// evaluates it with `l3_session_flow_from_meta`'s zero ports and `l4_present`
// false. So the first fragment terminates on the accept term and installs the
// association; the non-first fragment falls through to term 2's
// `from is-fragment then discard`.
//
// The `nat_frag_untranslated_dropped == 0` assertion is what stops this passing
// for the wrong reason: it proves the fragment was dropped by the FILTER on the
// hit path, not by the #6122 fail-closed drop that a consult MISS would take.
//
// RED on revert: delete the input-filter block from the `{ hit }` arm in
// poll_descriptor (or gate it on `decision.nat.nat64`) and the discarded case
// forwards + SNATs.
#[test]
fn nat_ordinary_association_hit_still_runs_interface_input_filter_5798() {
    // Returns (forward, nat_applied_snat, nat_frag_untranslated_dropped) for the
    // NON-first fragment.
    let run = |second_term_action: &str| -> (u64, u64, u64) {
        let mut snapshot = policy_deny_snapshot();
        snapshot.default_policy = "permit".to_string();
        snapshot.policies.clear();
        snapshot.neighbors = vec![frag_transit_wan_neighbor()];
        snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
            name: "snat-lan-wan".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            interface_mode: true,
            ..Default::default()
        }];
        snapshot.interfaces[0].filter_input_v4 = "frag-gate".to_string();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "frag-gate".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "allow-first".to_string(),
                    destination_ports: vec!["443".to_string()],
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "fragments".to_string(),
                    is_fragment: true,
                    action: second_term_action.to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        let forwarding = build_forwarding_state(&snapshot);

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("reth1.0");
        let mut sessions = SessionTable::new();
        let ha_state = BTreeMap::new();

        // FIRST fragment: terminates on the `destination-port 443` accept term,
        // is interface-SNAT'd, and installs the ordinary-NAT association.
        let first = udp_frag_frame_5689(0x2000, 0xf00d);
        let (_b1, dbg1) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &first,
            udp_frag_meta_5689(),
            true,
        );
        assert_eq!(
            dbg1.nat_applied_snat, 1,
            "the SNAT'd first fragment must translate and install the association"
        );
        assert_eq!(
            forwarding.nat64.frag_assoc.len(),
            1,
            "the first fragment must install exactly one ordinary-NAT association"
        );

        // NON-first fragment: association HIT, then the per-packet filter.
        let non_first = udp_frag_frame_5689(0x0001, 0xf00d);
        let (batch, dbg2) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &non_first,
            udp_frag_meta_5689(),
            true,
        );
        (
            dbg2.forward,
            dbg2.nat_applied_snat,
            batch.nat_frag_untranslated_dropped,
        )
    };

    // Control: with the fragment term set to `accept`, the ordinary-NAT
    // association hit forwards and inherits the SNAT translation. This proves
    // the seeded hit is real, so the discard case below cannot pass for an
    // unrelated reason.
    let (fwd_open, snat_open, miss_drop_open) = run("accept");
    assert_eq!(
        fwd_open, 1,
        "#5798 control: with an accepting fragment term the ordinary-NAT hit must forward"
    );
    assert_eq!(
        snat_open, 1,
        "#5798 control: the inherited fragment must be SNAT-translated"
    );
    assert_eq!(
        miss_drop_open, 0,
        "#5798 control: it was an association HIT, not a #6122 fail-closed miss"
    );

    // The guard.
    let (fwd_filtered, snat_filtered, miss_drop_filtered) = run("discard");
    assert_eq!(
        fwd_filtered, 0,
        "#5798: a NON-NAT64 (ordinary SNAT) association HIT must still be subject to the \
         per-packet interface input filter — `from is-fragment then discard` must drop it"
    );
    assert_eq!(
        snat_filtered, 0,
        "#5798: the filtered fragment must not be SNAT-translated and forwarded"
    );
    assert_eq!(
        miss_drop_filtered, 0,
        "#5798: the drop must come from the INPUT FILTER on the hit path, not from the #6122 \
         fail-closed association-miss drop (which would mean the association never hit and \
         this test proved nothing about the hit arm)"
    );
}
// #10689 rejects martian sources on transit before policy, session or egress
// filtering. The #7890 NoRoute control remains: NoRoute is outside the
// transit-source gate, so its ordinary policy adjudication still applies.

/// The unspecified-source witness, read as a delta the way the #7055 cells do.
fn unspecified_witness_7890() -> u64 {
    crate::afxdp::frame::L3_CTX_NONE_UNSPECIFIED_ADDR.load(std::sync::atomic::Ordering::Relaxed)
}
/// `frag_v4_transit_meta` with the source zeroed for the NoRoute control below.
///
/// The parsed source remains an unspecified address, but the source-class gate
/// intentionally excludes `NoRoute`, so policy still adjudicates this packet.
fn frag_v4_transit_meta_unspecified_src_7890() -> UserspaceDpMeta {
    UserspaceDpMeta {
        flow_src_addr: [0u8; 16],
        ..frag_v4_transit_meta()
    }
}

/// Zero the IPv4 source in the FRAME as well as the meta.
///
/// The meta is what the enforcement resolvers read, but `:3422`'s association
/// lookup is keyed on `packet_frame[l3_offset..]` — the raw header — so a cell
/// for that arm has to move both or the fixture is incoherent.
fn zero_v4_src_7890(mut frame: Vec<u8>) -> Vec<u8> {
    frame[26..30].copy_from_slice(&[0, 0, 0, 0]); // l3_offset 14 + 12
    frame
}

fn set_v4_dst_7890(mut frame: Vec<u8>, dst: [u8; 4]) -> Vec<u8> {
    frame[30..34].copy_from_slice(&dst); // l3_offset 14 + 16
    frame
}

/// ARM `:4684` — the flowless NoRoute policy-denial arm.
///
/// Derived class: a flowless packet whose destination resolves to NO route.
/// The arm's own comment names the reachable case as a dst-unspecified packet
/// that "dies at NoRoute"; an unspecified SOURCE reaches it by the other door —
/// a routable-looking header for which the FIB has nothing.
#[test]
fn unspecified_source_noroute_fragment_still_policy_denied_7890() {
    let snapshot = policy_deny_snapshot();
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    // 203.0.113.9 is in no route table in the fixture => NoRoute.
    let frame = set_v4_dst_7890(
        zero_v4_src_7890(frag_v4_transit_frame(
            crate::afxdp::tests_support::TEST_LAN_MAC,
        )),
        [203, 0, 113, 9],
    );
    let meta = UserspaceDpMeta {
        flow_dst_addr: [203, 0, 113, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ..frag_v4_transit_meta_unspecified_src_7890()
    };

    let before = unspecified_witness_7890();
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    assert!(
        unspecified_witness_7890() > before,
        "an unspecified address must have been SEEN on this packet's path"
    );
    assert_eq!(
        dbg.policy_deny, 1,
        "the NoRoute adjudication must DENY a flowless unspecified-source packet \
         on a default-deny box. Before #7890 this was 0: the resolver refused, \
         `adjudicated` stayed None, and the packet fell through the arm \
         UNADJUDICATED — the exact word the arm's own comment uses.\n\
         \n\
         Asserting `dbg.forward == 0` here instead does NOT bind this arm: a \
         NoRoute packet does not forward either way, so that assertion passes \
         under the reverted resolver. Measured — the site-local mutation \
         escaped the whole 5133-test suite with `forward` as the observable and \
         is caught with `policy_deny`."
    );
}

#[test]
fn flowless_fragment_bytes_are_charged_to_no_session_9956() {
    // #9956 F-051: both packet-accounting sites are flow-gated
    // (`poll_descriptor/mod.rs`: `if let Some(flow) = flow.as_ref()` before
    // `sessions.account_packet(..)`, and `flow_cache_hit.rs`), so a
    // flowless-forwarded (non-first fragment) packet is NEVER charged to a
    // session. The SAME chokepoint still counts it globally
    // (`forward_candidate_packets`) and per zone (`record_zone_traffic`), so
    // `SESSION_CLOSE`, flow export and `show security flow session`
    // under-report a fragmented flow by its entire non-first volume while the
    // zone/global totals tell the truth — a silent gap with no counter family
    // of its own.
    //
    // This cell drives TWO fragments of one plain (no-NAT) UDP datagram
    // through the real poll path: the FIRST (flow-backed, installs the
    // session) and the NON-first (flowless, forwards). Both forward and both
    // are counted globally; the session sees only the first.
    //
    // RED on base: the session carried 1 packet / 42 bytes instead of 2 / 84
    // with the gap silent. The shipped direction is the explicit flowless
    // counter family (charging a port-less fragment to a 5-tuple session is
    // ambiguous under port reuse): session + flowless reconciles with the
    // global total here — fixture-exact, not universal (`account_packet`
    // no-ops on not-yet-existing sessions, so production can still
    // under-count the session leg on install races).
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors = vec![frag_transit_wan_neighbor()];
    // No source_nat_rules / DNAT / static-NAT / NPTv6 -> a plain (no-NAT)
    // flow, so both fragments forward untranslated.
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    // (1) FIRST fragment: MF=1, offset 0, id 0xbeef. Flow-backed: installs
    //     the session and is charged to it at the shared chokepoint.
    let first = udp_frag_frame_5689(0x2000, 0xbeef);
    let (batch1, dbg1) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &first,
        udp_frag_meta_5689(),
        true,
    );
    assert_eq!(
        dbg1.forward, 1,
        "#9956 F-051 precondition: the first fragment must forward"
    );
    let mut first_request = binding
        .scratch
        .scratch_forwards
        .pop()
        .expect("#10285: first fragment pending TX request");
    first_request
        .overlap_admissions
        .take()
        .expect("#10285: first fragment overlap admission")
        .commit();
    drop(first_request);

    // (2) NON-first fragment: offset 1, SAME id 0xbeef. Flowless (#2344):
    //     forwards with no session to charge (RED-on-revert guard for the
    //     "still forwards" half lives in
    //     `nonnat_nonfirst_fragment_assoc_miss_still_forwards_6122`).
    let non_first = udp_frag_frame_5689(0x0001, 0xbeef);
    let (batch2, dbg2) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &non_first,
        udp_frag_meta_5689(),
        true,
    );
    assert_eq!(
        dbg2.forward, 1,
        "#9956 F-051 precondition: the non-first fragment must forward"
    );

    // Control: the global chokepoint counted BOTH packets.
    assert_eq!(
        batch1.forward_candidate_packets + batch2.forward_candidate_packets,
        2,
        "#9956 F-051 control: both fragments must be counted globally, so a \
         session total below 2 is a session-accounting gap rather than a \
         forwarding gap"
    );

    // THE FIX (#9956 F-051): the session still carries only the first
    // fragment — charging a port-less fragment to a 5-tuple session would be
    // ambiguous under port reuse — but the non-first volume is now VISIBLE in
    // the dedicated flowless family instead of silent. Frame lengths are the
    // byte basis (no forward-bytes counter exists; `rx_bytes` is
    // receive-side); in production session + flowless reconciles against the
    // zone-pair delta.
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: "10.0.61.100".parse().expect("src"),
        dst_ip: "172.16.80.200".parse().expect("dst"),
        src_port: 33333,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let c = sessions
        .session_counters(&key)
        .expect("#9956 F-051 precondition: the first fragment must have installed the session");
    assert_eq!(
        (c.fwd_packets, c.fwd_bytes),
        (1, first.len() as u64),
        "#9956 F-051: the session carries exactly the flow-backed first \
         fragment (RED form asserted 2 here: the gap this family closes)"
    );
    let flowless_packets = batch1.flowless_forward_packets + batch2.flowless_forward_packets;
    let flowless_bytes = batch1.flowless_forward_bytes + batch2.flowless_forward_bytes;
    assert_eq!(
        (flowless_packets, flowless_bytes),
        (1, non_first.len() as u64),
        "#9956 F-051: the flowless family must carry exactly the non-first \
         fragment's volume"
    );
    assert_eq!(
        c.fwd_packets + flowless_packets,
        batch1.forward_candidate_packets + batch2.forward_candidate_packets,
        "#9956 F-051: session + flowless must reconcile with the global total"
    );
    assert_eq!(
        c.fwd_bytes + flowless_bytes,
        (first.len() + non_first.len()) as u64,
        "#9956 F-051: session + flowless bytes must match the forwarded volume"
    );
    assert_eq!(
        forwarding.nat64.frag_overlap.len(),
        1,
        "#10285: queued non-first request retains the overlap entry until \
         TX acceptance"
    );
    for mut request in binding.scratch.scratch_forwards.drain(..) {
        if let Some(mut admissions) = request.overlap_admissions.take() {
            admissions.commit();
        }
    }
    assert_eq!(
        forwarding.nat64.frag_overlap.len(),
        1,
        "#10285: accepted first+last requests complete admission but retain \
         overlap ranges through the reassembly window (#13680)"
    );
}

/// Drive a flowless tail through neighbor parking and the real retry sweep
/// with blanket interface SNAT. Returns the retry counters and wire frame.
fn retry_blanket_nat_fragment_10957(proto: u8) -> (BatchCounters, Vec<u8>) {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors.clear();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let tail = if proto == PROTO_UDP {
        udp_frag_frame_5689(0x0001, 0xbeef)
    } else {
        raw_frag_frame_10957(proto, 0x0001, 0xbeef)
    };
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &tail,
        udp_native_frag_meta_5689(),
        true,
    );
    assert_eq!(dbg.missing_neigh, 1, "tail must take MissingNeighbor");
    assert_eq!(dbg.forward, 0, "tail must not forward before resolution");
    assert_eq!(
        batch.nat_frag_untranslated_dropped, 0,
        "tail must park rather than be dropped at admission"
    );
    assert_eq!(
        binding.pending_neigh.len(),
        1,
        "tail must be held by the pending-neighbor queue"
    );
    assert_eq!(sessions.len(), 0, "flowless tail must not create a session");
    let pending_key = *binding.pending_neigh.keys().next().expect("pending key");
    assert_eq!(pending_key.0, 12, "pending key uses route egress");
    assert_eq!(
        pending_key.1,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        "on-link destination is its own next hop"
    );

    let mut bindings = vec![binding, BindingWorker::new_for_mirror_test(1, 0, 11, 0)];
    bindings[1].interface = Arc::<str>::from("ge-0-0-0.80");
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    learn_dynamic_neighbor(
        &forwarding,
        &dynamic_neighbors,
        pending_key.0,
        80,
        pending_key.1,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
    );
    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut shared_recycles = Vec::new();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (ingress, right) = rest.split_first_mut().expect("ingress binding");
    let mut retry_counters = BatchCounters::default();
    let recent_exceptions = std::sync::Arc::new(std::sync::Mutex::new(
        crate::afxdp::ExceptionEventRing::new(),
    ));
    let mut debug_counters = crate::afxdp::DebugPollCounters::default();
    retry_pending_neigh(
        ingress,
        left,
        0,
        right,
        &binding_lookup,
        &mirror_targets,
        &forwarding,
        &dynamic_neighbors,
        None,
        123_000_000_100,
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut retry_counters,
        &recent_exceptions,
        &mut debug_counters,
    );
    assert!(
        bindings[0].pending_neigh.is_empty(),
        "neighbor resolution must consume the pending tail"
    );
    assert_eq!(
        retry_counters.nat_frag_untranslated_dropped, 0,
        "blanket interface SNAT can translate this address-only tail"
    );
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len(),
        1,
        "exactly one replay must reach the cross-UMEM egress queue"
    );
    (
        retry_counters,
        bindings[1]
            .tx_pipeline
            .pending_tx_local
            .front()
            .expect("replay request")
            .bytes
            .clone(),
    )
}

fn raw_frag_frame_10957(proto: u8, frag_off: u16, id: u16) -> Vec<u8> {
    let mut f = crate::afxdp::tests_support::TEST_LAN_MAC.to_vec();
    f.extend_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, 0x08, 0x00]);
    let payload = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&id.to_be_bytes());
    ip[6..8].copy_from_slice(&frag_off.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&[10, 0, 61, 100]);
    ip[16..20].copy_from_slice(&[172, 16, 80, 200]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(&payload);
    f
}

#[test]
fn blanket_snat_udp_tail_is_translated_after_neighbor_resolution_10957() {
    // #10957 RED before the fix: this is held with a default NatDecision and
    // retry transmits source 10.0.61.100. The blanket interface-SNAT rule can
    // translate an address-only tail, so the deferred path must re-run NAT.
    let (retry_counters, replay) = retry_blanket_nat_fragment_10957(PROTO_UDP);
    assert_eq!(
        retry_counters.nat_frag_untranslated_dropped, 0,
        "UDP tail can be translated; retry should not need the fail-closed drop"
    );
    assert_eq!(
        &replay[30..34],
        &[172, 16, 80, 8],
        "#10957: a blanket-rule UDP tail must leave with the translated source, never 10.0.61.100"
    );
}

#[test]
fn stage11_raw_esp_tail_still_reassembles_after_neighbor_resolution_10957() {
    // Stage-11 guard: raw ESP is not blanket-SNATed on retry. It keeps its
    // passthrough source, parks while its neighbor is missing, then transmits
    // for receiver-side reassembly. The companion Stage-11 poll test pins that
    // this raw shape is not claimed by the IPsec SA gate.
    let (retry_counters, replay) = retry_blanket_nat_fragment_10957(PROTO_ESP);
    assert_eq!(
        retry_counters.nat_frag_untranslated_dropped, 0,
        "raw ESP tail must not be fail-closed as a translatable NAT tail"
    );
    assert_eq!(
        &replay[30..34],
        &[10, 0, 61, 100],
        "raw ESP reassembly requires the original passthrough source"
    );
}

#[test]
fn missing_neighbor_first_fragment_installs_frag_assoc_13526() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors.clear();
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        match_applications: vec![NatAppTermWire {
            protocol: PROTO_UDP as u16,
            ports: vec![NatPortRangeWire {
                low: 443,
                high: 443,
            }],
            src_ports: vec![],
            icmp_type: None,
            icmp_code: None,
        }],
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();

    let first = udp_frag_frame_5689(0x2000, 0xbeef);
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &first,
        udp_native_frag_meta_5689(),
        true,
    );
    assert_eq!(
        dbg.missing_neigh, 1,
        "#13526 premise: the first fragment must take the missing-neighbor path"
    );
    assert_eq!(sessions.len(), 1, "#13526 premise: the seed installs exactly one session");

    assert_eq!(
        forwarding.nat64.frag_assoc.len(), 1,
        "#13526: a committed first-fragment MissingNeighborSeed must publish its fragment association"
    );
    // A session-live association must let the tail carry the committed SNAT
    // decision into the same pending-neighbor path, rather than failing the
    // generic translation-required fence.
    let mut tail_binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    tail_binding.interface = Arc::<str>::from("reth1.0");
    let tail = udp_frag_frame_5689(0x0001, 0xbeef);
    let (tail_batch, tail_dbg) = txn_run_descriptor_checked(
        &mut tail_binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &tail,
        udp_native_frag_meta_5689(),
        true,
    );
    assert_eq!(tail_dbg.missing_neigh, 1);
    assert_eq!(tail_batch.nat_frag_untranslated_dropped, 0);
    assert_eq!(tail_binding.pending_neigh.len(), 1);
    assert!(
        tail_binding.pending_neigh.values().next().unwrap().decision.nat.rewrite_src.is_some(),
        "#13526: the associated source rewrite must remain attached to the parked tail"
    );
}
#[test]
fn missing_neighbor_syn_sheds_opening_session_at_capacity_13526() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.neighbors.clear();
    let forwarding = build_forwarding_state(&snapshot);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    sessions.set_max_sessions_for_test(1);
    let opening_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        src_port: 40000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    assert!(sessions.install_with_protocol(
        opening_key.clone(),
        frag_test_decision(),
        SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false,
            ingress_zone: TEST_LAN_ZONE_ID,
            egress_zone: TEST_WAN_ZONE_ID,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 24,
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
            nat_scope_ifindex: None,
        },
        1_000_000_000,
        PROTO_TCP,
        TCP_FLAG_SYN,
    ));
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(172, 16, 80, 200),
        12345,
        443,
        TCP_FLAG_SYN,
        TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let ha_state = BTreeMap::new();
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(dbg.missing_neigh, 1, "#13526 premise: seed takes neighbor-miss arm");
    let mut opening_present = false;
    sessions.iter_with_origin(|key, _, _, _| {
        opening_present |= key == &opening_key;
    });
    assert!(
        !opening_present,
        "#13526: an incomplete local TCP opening must be pressure-shed before seed refusal"
    );
    assert_eq!(sessions.len(), 1, "#13526: new missing-neighbor seed occupies the reclaimed slot");
    let mut seeds = Vec::new();
    sessions.iter_with_origin(|key, _, _, origin| {
        if origin == SessionOrigin::MissingNeighborSeed {
            seeds.push(key.clone());
        }
    });
    assert_eq!(seeds.len(), 1, "#13526: successful pressure admission commits one seed");
    // An established session is not a pressure victim; at capacity the new
    // seed must remain refused and the established entry must survive.
    let mut established_sessions = SessionTable::new();
    established_sessions.set_max_sessions_for_test(1);
    assert!(established_sessions.install_with_protocol(
        opening_key.clone(),
        frag_test_decision(),
        SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false,
            ingress_zone: TEST_LAN_ZONE_ID,
            egress_zone: TEST_WAN_ZONE_ID,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 24,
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
            nat_scope_ifindex: None,
        },
        1_000_000_000,
        PROTO_TCP,
        crate::tcp_flags::TCP_ACK,
    ));
    let mut established_binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    established_binding.interface = Arc::<str>::from("reth1.0");
    let (_batch, established_dbg) = txn_run_descriptor_checked(
        &mut established_binding,
        &mut established_sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(established_dbg.missing_neigh, 1);
    assert_eq!(established_sessions.len(), 1);
    assert_eq!(established_sessions.admission_refused(), 1);
    let mut established_present = false;
    let mut seed_count = 0;
    established_sessions.iter_with_origin(|key, _, _, origin| {
        established_present |= key == &opening_key;
        seed_count += usize::from(origin == SessionOrigin::MissingNeighborSeed);
    });
    assert!(established_present, "#13526: established session must survive capacity refusal");
    assert_eq!(seed_count, 0, "#13526: refuse seed when no pressure-safe victim exists");
}
