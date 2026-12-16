use super::*;
use crate::afxdp::forward_request::{
    build_live_forward_request_from_frame_with_dynamic_and_dpi,
    evaluate_lladdrless_egress_output_filter_with_dpi,
};
use crate::afxdp::neighbor_dispatch::retry_pending_neigh_with_sessions;
use crate::afxdp::tx::test_support::build_ipv4_test_packet;
use crate::{
    ClassOfServiceSnapshot, CoSForwardingClassSnapshot, CoSSchedulerMapEntrySnapshot,
    CoSSchedulerMapSnapshot, CoSSchedulerSnapshot, ConfigSnapshot, FirewallFilterSnapshot,
    FirewallTermSnapshot, InterfaceSnapshot, PolicerSnapshot, ZoneSnapshot,
};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

fn dpi_test_snapshot(
    input_filter: Option<FirewallFilterSnapshot>,
    output_filter: Option<FirewallFilterSnapshot>,
    policers: Vec<PolicerSnapshot>,
) -> ConfigSnapshot {
    let mut filters = Vec::new();
    let in_name = input_filter.as_ref().map(|f| f.name.clone()).unwrap_or_default();
    let out_name = output_filter.as_ref().map(|f| f.name.clone()).unwrap_or_default();
    if let Some(f) = input_filter {
        filters.push(f);
    }
    if let Some(f) = output_filter {
        filters.push(f);
    }
    ConfigSnapshot {
        zones: vec![
            ZoneSnapshot {
                name: "trust".into(),
                id: 1,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "untrust".into(),
                id: 2,
                ..Default::default()
            },
        ],
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/0.0".into(),
                linux_name: "ge-0-0-0".into(),
                ifindex: 11,
                parent_ifindex: 11,
                zone: "trust".into(),
                hardware_addr: "02:00:00:00:00:11".into(),
                filter_input_v4: in_name,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/1.0".into(),
                linux_name: "ge-0-0-1".into(),
                ifindex: 22,
                parent_ifindex: 22,
                zone: "untrust".into(),
                hardware_addr: "02:00:00:00:00:22".into(),
                filter_output_v4: out_name,
                cos_scheduler_map: "wan-map".into(),
                ..Default::default()
            },
        ],
        filters,
        policers,
        class_of_service: Some(ClassOfServiceSnapshot {
            forwarding_classes: vec![
                CoSForwardingClassSnapshot {
                    name: "best-effort".into(),
                    queue: 0,
                },
                CoSForwardingClassSnapshot {
                    name: "ef".into(),
                    queue: 1,
                },
            ],
            schedulers: vec![
                CoSSchedulerSnapshot {
                    name: "be-sched".into(),
                    priority: "low".into(),
                    transmit_rate_bytes: 4_000_000,
                    buffer_size_bytes: 128_000,
                    ..Default::default()
                },
                CoSSchedulerSnapshot {
                    name: "ef-sched".into(),
                    priority: "high".into(),
                    transmit_rate_bytes: 6_000_000,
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
                        forwarding_class: "ef".into(),
                        scheduler: "ef-sched".into(),
                    },
                ],
            }],
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn enable_tls_dpi_catalog(forwarding: &mut ForwardingState) -> u16 {
    let cat = crate::dpi::DpiCatalog::with_defaults(true);
    let tls_id = cat
        .resolve_app_id_by_name("junos:TLS")
        .expect("builtin junos:TLS app id");
    forwarding.dpi_catalog = Arc::new(cat);
    forwarding.has_dpi = true;
    forwarding.filter_state.bind_dpi_catalog(&forwarding.dpi_catalog);
    tls_id
}

fn make_tcp_v4_test_data() -> (Vec<u8>, UserspaceDpMeta, SessionFlow, SessionDecision) {
    let pkt = build_ipv4_test_packet(64);
    let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[26], pkt[27], pkt[28], pkt[29]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[30], pkt[31], pkt[32], pkt[33]));
    let mut meta = UserspaceDpMeta {
        ingress_ifindex: 11,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: pkt.len() as u16,
        flow_src_port: 40000,
        flow_dst_port: 443,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr[..4].copy_from_slice(&pkt[26..30]);
    meta.flow_dst_addr[..4].copy_from_slice(&pkt[30..34]);
    let flow = SessionFlow {
        src_ip,
        dst_ip,
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip,
            dst_ip,
            src_port: 40000,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 22,
            tx_ifindex: 22,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            neighbor_mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x22]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    (pkt, meta, flow, decision)
}

#[test]
fn tx_selection_applies_dpi_input_policer_cos_dscp_and_output_discard_20063() {
    let (pkt, meta, flow, decision) = make_tcp_v4_test_data();
    let desc = XdpDesc {
        addr: 0,
        len: pkt.len() as u32,
        options: 0,
    };
    let bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 22, 0),
    ];
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let ident = bindings[0].identity();

    // 1. Input filter with dynamic-application junos:TLS -> deferred PPS policer
    //    (limit 1 pps, burst 1 pkt), forwarding-class ef (queue 1), dscp 46.
    let in_filter = FirewallFilterSnapshot {
        name: "in-dpi".into(),
        family: "inet".into(),
        origin_family: String::new(),
        terms: vec![
            FirewallTermSnapshot {
                name: "tls-term".into(),
                dynamic_applications: vec!["junos:TLS".into()],
                policer: "p-tls".into(),
                forwarding_class: "ef".into(),
                dscp_rewrite: Some(46),
                action: "accept".into(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "default".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
    };
    let policer = PolicerSnapshot {
        name: "p-tls".into(),
        pps_limit: 1,
        burst_packets: 1,
        discard_excess: true,
        then_action: "discard".into(),
        ..Default::default()
    };
    let snap = dpi_test_snapshot(Some(in_filter), None, vec![policer]);
    let mut forwarding = build_forwarding_state(&snap);
    let tls_id = enable_tls_dpi_catalog(&mut forwarding);

    // Unclassified (dpi_app_id == 0) must NOT match tls-term.
    let unclass = build_live_forward_request_from_frame_with_dynamic_and_dpi(
        &lookup,
        0,
        &ident,
        desc,
        &pkt,
        meta,
        &decision,
        &forwarding,
        Some(&flow),
        None,
        false,
        1_000_000_000,
        None,
        None,
        None,
        None,
        None,
        None,
        0,
    )
    .expect("unclassified packet admits via default term");
    assert_ne!(unclass.cos_queue_id, Some(1), "unclassified must not get ef queue");
    assert_eq!(unclass.dscp_rewrite, None, "unclassified must not get dscp rewrite");

    // Classified packet 1 (dpi_app_id == TLS): matches tls-term, gets EF queue 1,
    // DSCP rewrite 46, and consumes the 1-packet burst token ONCE.
    let pkt1 = build_live_forward_request_from_frame_with_dynamic_and_dpi(
        &lookup,
        0,
        &ident,
        desc,
        &pkt,
        meta,
        &decision,
        &forwarding,
        Some(&flow),
        None,
        false,
        1_000_000_000,
        None,
        None,
        None,
        None,
        None,
        None,
        tls_id,
    )
    .expect("first classified packet passes burst-1 policer");
    assert_eq!(pkt1.cos_queue_id, Some(1), "classified TLS must select ef queue 1");
    assert_eq!(pkt1.dscp_rewrite, Some(46), "classified TLS must apply dscp rewrite 46");

    // Classified packet 2 at same timestamp: burst-1 policer is now exhausted -> dropped!
    let pkt2 = build_live_forward_request_from_frame_with_dynamic_and_dpi(
        &lookup,
        0,
        &ident,
        desc,
        &pkt,
        meta,
        &decision,
        &forwarding,
        Some(&flow),
        None,
        false,
        1_000_000_000,
        None,
        None,
        None,
        None,
        None,
        None,
        tls_id,
    );
    assert!(
        pkt2.is_none(),
        "second classified TLS packet must be dropped by deferred input policer"
    );

    // 2. Output filter with dynamic-application junos:TLS -> discard, followed by accept.
    let out_filter = FirewallFilterSnapshot {
        name: "out-dpi".into(),
        family: "inet".into(),
        origin_family: String::new(),
        terms: vec![
            FirewallTermSnapshot {
                name: "drop-tls".into(),
                dynamic_applications: vec!["junos:TLS".into()],
                action: "discard".into(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "allow-rest".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
    };
    let snap_out = dpi_test_snapshot(None, Some(out_filter), vec![]);
    let mut fwd_out = build_forwarding_state(&snap_out);
    let tls_id_out = enable_tls_dpi_catalog(&mut fwd_out);

    // Immediate forward path: unclassified passes, classified TLS drops.
    assert!(
        build_live_forward_request_from_frame_with_dynamic_and_dpi(
            &lookup, 0, &ident, desc, &pkt, meta, &decision, &fwd_out, Some(&flow),
            None, false, 2_000_000_000, None, None, None, None, None, None, 0,
        )
        .is_some(),
        "unclassified must pass output filter"
    );
    assert!(
        build_live_forward_request_from_frame_with_dynamic_and_dpi(
            &lookup, 0, &ident, desc, &pkt, meta, &decision, &fwd_out, Some(&flow),
            None, false, 2_000_000_000, None, None, None, None, None, None, tls_id_out,
        )
        .is_none(),
        "classified TLS must be dropped by output dynamic-application discard term"
    );

    // Lladdrless xfrmi output-filter path: unclassified admits, classified TLS drops.
    assert!(evaluate_lladdrless_egress_output_filter_with_dpi(
        &ident, &pkt, meta, &decision, &fwd_out, Some(&flow), None, 2_000_000_000, None, None, 0,
    ));
    assert!(!evaluate_lladdrless_egress_output_filter_with_dpi(
        &ident, &pkt, meta, &decision, &fwd_out, Some(&flow), None, 2_000_000_000, None, None,
        tls_id_out,
    ));

    // 3. Deferred-neighbor retry path (`retry_pending_neigh_with_sessions`):
    //    parked packet whose flow has finalized TLS DPI in SessionTable must be
    //    dropped by the output dynamic-application discard term upon ARP resolve.
    let mut neigh_bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 22, 0),
    ];
    neigh_bindings[0]
        .umem
        .area_mut()
        .expect("area")
        .slice_mut(0, pkt.len())
        .expect("slice")
        .copy_from_slice(&pkt);
    let nh_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let mut pending_dec = decision;
    pending_dec.resolution.disposition = ForwardingDisposition::MissingNeighbor;
    pending_dec.resolution.neighbor_mac = None;
    let neigh_key = (22, nh_ip);
    neigh_bindings[0].pending_neigh.insert(
        neigh_key,
        PendingNeighPacket {
            addr: 0,
            desc,
            meta,
            decision: pending_dec,
            flow_key: Some(flow.forward_key.clone()),
            queued_ns: 1_000_000,
            probe_attempts: 0,
            dpi_app_id: 0,
            fabric_ingress_zone: None,
        },
    );
    let dyn_neigh = Arc::new(ShardedNeighborMap::default());
    dyn_neigh.insert(
        neigh_key,
        NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );
    let mut sessions = SessionTable::new();
    let _ = sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        decision,
        SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 11,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 0,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 1,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        SessionOrigin::ForwardFlow,
        1_000_000,
        PROTO_TCP,
        0,
    );
    sessions.seed_dpi_app_id_for_key(&flow.forward_key, tls_id_out);

    let neigh_lookup = WorkerBindingLookup::from_bindings(&neigh_bindings);
    let mirror_targets = MirrorTargetMap::default();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut shared_recycles = Vec::new();
    let mut counters = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let area = UmemAreaHandle::from_umem(&neigh_bindings[0].umem);
    let (left, rest) = neigh_bindings.split_at_mut(0);
    let (binding0, right) = rest.split_first_mut().expect("binding0");
    retry_pending_neigh_with_sessions(
        binding0,
        left,
        0,
        right,
        &neigh_lookup,
        &mirror_targets,
        &fwd_out,
        &dyn_neigh,
        None,
        2_000_000,
        area.area(),
        &mut shared_recycles,
        None,
        &mut counters,
        &recent_exceptions,
        &mut dbg,
        Some(&sessions),
    );
    assert!(
        neigh_bindings[1].tx_pipeline.pending_tx_prepared.is_empty()
            && neigh_bindings[1].tx_pipeline.pending_tx_local.is_empty(),
        "deferred-neighbor retry with finalized TLS DPI must drop on output dynamic-application discard"
    );
    assert_eq!(
        neigh_bindings[0].tx_pipeline.pending_fill_frames.len(),
        1,
        "dropped deferred-neighbor descriptor must recycle once"
    );
}

#[test]
fn dpi_alias_and_cross_vrf_reverse_resolved_key_matches_output_filter_20063() {
    // Seat 2 regression (#20063): on forward-wire-alias, cross-VRF reverse, or
    // non-first fragment hits, `resolved.key != flow.forward_key` (or
    // `flow_key` is `None`). Querying `sessions.dpi_state_for(&flow.forward_key)`
    // returns 0; threading the canonical resolved `dpi_app_id` through
    // immediate TX, lladdrless output filter, and `PendingNeighPacket` enforces
    // the output dynamic-application discard term.
    let (pkt, meta, flow, decision) = make_tcp_v4_test_data();
    let desc = XdpDesc {
        addr: 0,
        len: pkt.len() as u32,
        options: 0,
    };
    let out_filter = FirewallFilterSnapshot {
        name: "out-dpi".into(),
        family: "inet".into(),
        origin_family: String::new(),
        terms: vec![
            FirewallTermSnapshot {
                name: "drop-tls".into(),
                dynamic_applications: vec!["junos:TLS".into()],
                action: "discard".into(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "allow-rest".into(),
                action: "accept".into(),
                ..Default::default()
            },
        ],
    };
    let snap_out = dpi_test_snapshot(None, Some(out_filter), vec![]);
    let mut fwd_out = build_forwarding_state(&snap_out);
    let tls_id_out = enable_tls_dpi_catalog(&mut fwd_out);

    // Canonical session key differs from incoming `flow.forward_key` (e.g.,
    // cross-VRF reverse or forward-wire-alias key where the canonical entry
    // carries the finalized DPI AppID).
    let mut canonical_key = flow.forward_key.clone();
    canonical_key.src_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 99, 10));
    assert_ne!(canonical_key, flow.forward_key);

    let mut sessions = SessionTable::new();
    let _ = sessions.install_with_protocol_with_origin(
        canonical_key.clone(),
        decision,
        SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: true,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 11,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 0,
            fabric_ingress: false,
            is_reverse: true,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 1,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        SessionOrigin::ForwardFlow,
        1_000_000,
        PROTO_TCP,
        0,
    );
    sessions.seed_dpi_app_id_for_key(&canonical_key, tls_id_out);

    // Raw `flow.forward_key` misses in SessionTable (returns 0); canonical key hits.
    assert_eq!(sessions.dpi_state_for(&flow.forward_key).0, 0);
    let canonical_dpi_app_id = sessions.dpi_state_for(&canonical_key).0;
    assert_eq!(canonical_dpi_app_id, tls_id_out);

    let bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 22, 0),
    ];
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let ident = bindings[0].identity();

    // 1. Immediate TX build with canonical resolved `dpi_app_id` drops TLS.
    assert!(
        build_live_forward_request_from_frame_with_dynamic_and_dpi(
            &lookup,
            0,
            &ident,
            desc,
            &pkt,
            meta,
            &decision,
            &fwd_out,
            Some(&flow),
            None,
            false,
            2_000_000_000,
            None,
            None,
            None,
            None,
            None,
            None,
            canonical_dpi_app_id,
        )
        .is_none(),
        "canonical resolved dpi_app_id must enforce output dynamic-application discard"
    );

    // 2. Lladdrless output filter with canonical resolved `dpi_app_id` drops TLS.
    assert!(!evaluate_lladdrless_egress_output_filter_with_dpi(
        &ident,
        &pkt,
        meta,
        &decision,
        &fwd_out,
        Some(&flow),
        None,
        2_000_000_000,
        None,
        None,
        canonical_dpi_app_id,
    ));

    // 3. Deferred-neighbor retry: PendingNeighPacket with mismatched `flow_key`
    //    AND flowless (`flow_key: None`, non-first fragment) both carry
    //    `dpi_app_id = canonical_dpi_app_id` and MUST drop on ARP resolve.
    for (label, buffered_key) in [
        ("alias_mismatch_key", Some(flow.forward_key.clone())),
        ("flowless_fragment", None),
    ] {
        let mut neigh_bindings = vec![
            BindingWorker::new_for_mirror_test(0, 0, 11, 0),
            BindingWorker::new_for_mirror_test(1, 0, 22, 0),
        ];
        neigh_bindings[0]
            .umem
            .area_mut()
            .expect("area")
            .slice_mut(0, pkt.len())
            .expect("slice")
            .copy_from_slice(&pkt);
        let nh_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let mut pending_dec = decision;
        pending_dec.resolution.disposition = ForwardingDisposition::MissingNeighbor;
        pending_dec.resolution.neighbor_mac = None;
        let neigh_key = (22, nh_ip);
        neigh_bindings[0].pending_neigh.insert(
            neigh_key,
            PendingNeighPacket {
                addr: 0,
                desc,
                meta,
                decision: pending_dec,
                flow_key: buffered_key,
                queued_ns: 1_000_000,
                probe_attempts: 0,
                dpi_app_id: canonical_dpi_app_id,
                fabric_ingress_zone: None,
            },
        );
        let dyn_neigh = Arc::new(ShardedNeighborMap::default());
        dyn_neigh.insert(
            neigh_key,
            NeighborEntry {
                mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            },
        );
        let neigh_lookup = WorkerBindingLookup::from_bindings(&neigh_bindings);
        let mirror_targets = MirrorTargetMap::default();
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let mut shared_recycles = Vec::new();
        let mut counters = BatchCounters::default();
        let mut dbg = DebugPollCounters::default();
        let area = UmemAreaHandle::from_umem(&neigh_bindings[0].umem);
        let (left, rest) = neigh_bindings.split_at_mut(0);
        let (binding0, right) = rest.split_first_mut().expect("binding0");
        retry_pending_neigh_with_sessions(
            binding0,
            left,
            0,
            right,
            &neigh_lookup,
            &mirror_targets,
            &fwd_out,
            &dyn_neigh,
            None,
            2_000_000,
            area.area(),
            &mut shared_recycles,
            None,
            &mut counters,
            &recent_exceptions,
            &mut dbg,
            Some(&sessions),
        );
        assert!(
            neigh_bindings[1].tx_pipeline.pending_tx_prepared.is_empty()
                && neigh_bindings[1].tx_pipeline.pending_tx_local.is_empty(),
            "{label}: PendingNeighPacket carrying canonical dpi_app_id must drop on output filter"
        );
        assert_eq!(
            neigh_bindings[0].tx_pipeline.pending_fill_frames.len(),
            1,
            "{label}: dropped deferred-neighbor descriptor must recycle once"
        );
    }
}
