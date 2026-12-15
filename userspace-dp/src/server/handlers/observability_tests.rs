use super::*;
use crate::protocol::InterfaceSnapshot;

#[test]
fn capture_interface_scope_preserves_vlan_unit_and_physical_parent_19697() {
    let rows = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0".to_string(),
            linux_name: "ge-0-0-0".to_string(),
            ifindex: 5,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/0.10".to_string(),
            linux_name: "ge-0-0-0.10".to_string(),
            parent_linux_name: "ge-0-0-0".to_string(),
            ifindex: 10,
            parent_ifindex: 5,
            vlan_id: 10,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/0.20".to_string(),
            linux_name: "ge-0-0-0.20".to_string(),
            parent_linux_name: "ge-0-0-0".to_string(),
            ifindex: 20,
            parent_ifindex: 5,
            vlan_id: 20,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/0.100".to_string(),
            linux_name: "ge-0-0-0.100".to_string(),
            parent_linux_name: "ge-0-0-0".to_string(),
            ifindex: 100_001,
            parent_ifindex: 5,
            vlan_id: 100,
            inner_vlan_id: 200,
            outer_tpid: 0x88a8,
            ..Default::default()
        },
    ];

    // Named VLAN 10 unit keeps parent binding ifindex 5 (for raw AF_XDP RX)
    // AND sets VLAN filter outer_vid=10 so VLAN 20 siblings are excluded.
    let (ifindexes, vlan) =
        resolve_capture_interface_scope_from_rows(&rows, &[], "ge-0-0-0.10");
    assert!(ifindexes.contains(&10) && ifindexes.contains(&5));
    assert!(vlan.active);
    assert_eq!(vlan.outer_vid, 10);
    assert_eq!(vlan.inner_vid, 0);
    assert!(!vlan.accept_untagged);

    // Named QinQ unit captures exact (0x88a8, 100, 200) tuple.
    let (q_ifindexes, q_vlan) =
        resolve_capture_interface_scope_from_rows(&rows, &[], "ge-0/0/0.100");
    assert!(q_ifindexes.contains(&100_001) && q_ifindexes.contains(&5));
    assert!(q_vlan.active);
    assert_eq!(q_vlan.outer_vid, 100);
    assert_eq!(q_vlan.inner_vid, 200);
    assert_eq!(q_vlan.outer_tpid, 0x88a8);

    // Physical parent port leaves VLAN filter inactive so all child units pass.
    let (p_ifindexes, p_vlan) =
        resolve_capture_interface_scope_from_rows(&rows, &[], "ge-0-0-0");
    assert!(p_ifindexes.contains(&5));
    assert!(p_ifindexes.contains(&10));
    assert!(p_ifindexes.contains(&20));
    assert!(!p_vlan.active);
}

#[test]
fn trace_physical_trunk_matches_all_children_independent_of_row_order_19698() {
    let base_first = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0".to_string(),
            linux_name: "ge-0-0-0".to_string(),
            ifindex: 5,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/0.10".to_string(),
            linux_name: "ge-0-0-0.10".to_string(),
            parent_linux_name: "ge-0-0-0".to_string(),
            ifindex: 10,
            parent_ifindex: 5,
            vlan_id: 10,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/0.20".to_string(),
            linux_name: "ge-0-0-0.20".to_string(),
            parent_linux_name: "ge-0-0-0".to_string(),
            ifindex: 20,
            parent_ifindex: 5,
            vlan_id: 20,
            ..Default::default()
        },
    ];
    let mut children_first = base_first.clone();
    children_first.reverse();

    for rows in [&base_first, &children_first] {
        for query in ["ge-0/0/0", "ge-0-0-0"] {
            let (ifindexes, parent) = resolve_trace_interface_scope_from_rows(rows, &[], query);
            assert_eq!(parent, 5, "query={query}");
            assert!(
                ifindexes.contains(&5) && ifindexes.contains(&10) && ifindexes.contains(&20)
            );

            let mut f = TraceFilter::default();
            f.ingress_parent_ifindex = parent;
            for (i, &idx) in ifindexes.iter().take(MAX_TRACE_IFINDEXES).enumerate() {
                f.ingress_ifindexes[i] = idx;
                f.ingress_ifindex_count = (i + 1) as u8;
            }
            assert!(f.matches_ingress_interface(5, 5), "untagged base");
            assert!(f.matches_ingress_interface(10, 5), "child VLAN 10");
            assert!(f.matches_ingress_interface(20, 5), "child VLAN 20");
            assert!(!f.matches_ingress_interface(99, 99), "unrelated interface");
        }

        // Child-scoped request matches ONLY that child unit, never parent or sibling.
        let (child_ifindexes, child_parent) =
            resolve_trace_interface_scope_from_rows(rows, &[], "ge-0/0/0.10");
        assert_eq!(child_parent, 0);
        assert_eq!(child_ifindexes, vec![10]);
        let mut cf = TraceFilter::default();
        cf.ingress_ifindexes[0] = 10;
        cf.ingress_ifindex_count = 1;
        assert!(cf.matches_ingress_interface(10, 5));
        assert!(!cf.matches_ingress_interface(20, 5));
        assert!(!cf.matches_ingress_interface(5, 5));
    }
}

#[test]
fn capture_bvi_scope_and_name_use_bridge_domains_fallback_19812() {
    let mut snap = crate::protocol::ConfigSnapshot::default();
    snap.bridge_domains
        .push(crate::protocol::BridgeDomainSnapshot {
            name: "bd100".to_string(),
            routing_interface: "irb.100".to_string(),
            irb_ifindex: 60100,
            ..Default::default()
        });
    let guard = ServerState {
        status: crate::protocol::ProcessStatus::default(),
        snapshot: Some(snap),
        afxdp: crate::afxdp::Coordinator::new(),
        state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };

    let (ifindexes, vlan) = resolve_capture_interface_scope(&guard, "irb.100");
    assert_eq!(ifindexes, vec![60100]);
    assert!(!vlan.active);
    assert_eq!(interface_name_for_ifindex(&guard, 60100), "irb.100");

    let (missing_ifindexes, _) = resolve_capture_interface_scope(&guard, "irb.999");
    assert!(missing_ifindexes.is_empty());
}

#[test]
fn trace_zone_selection_and_labels_preserve_full_u32_in_both_orders_19862() {
    use std::net::IpAddr;

    const DEPT96: u32 = 3_747_813_571; // low16 = 6339
    const DEPT772: u32 = 2_639_599_811; // low16 = 6339
    const DEPT5146: u32 = 4_065_525_760; // low16 = 0

    let zones_fwd = vec![
        crate::protocol::ZoneSnapshot {
            name: "dept96".to_string(),
            id: DEPT96,
            ..Default::default()
        },
        crate::protocol::ZoneSnapshot {
            name: "dept772".to_string(),
            id: DEPT772,
            ..Default::default()
        },
        crate::protocol::ZoneSnapshot {
            name: "dept5146".to_string(),
            id: DEPT5146,
            ..Default::default()
        },
    ];
    let mut zones_rev = zones_fwd.clone();
    zones_rev.reverse();

    for zones in [&zones_fwd, &zones_rev] {
        let mut snap = crate::protocol::ConfigSnapshot::default();
        snap.zones = zones.clone();
        let guard = ServerState {
            status: crate::protocol::ProcessStatus::default(),
            snapshot: Some(snap),
            afxdp: crate::afxdp::Coordinator::new(),
            state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        };

        // Full-width lookup distinguishes dept96 vs dept772 and keeps dept5146 nonzero.
        assert_eq!(zone_id_by_name(&guard, "dept96"), Some(DEPT96));
        assert_eq!(zone_id_by_name(&guard, "dept772"), Some(DEPT772));
        assert_eq!(zone_id_by_name(&guard, "dept5146"), Some(DEPT5146));
        assert_eq!(zone_id_by_name(&guard, ""), Some(0));

        // Reverse name lookup labels each zone accurately regardless of snapshot order.
        assert_eq!(zone_name_by_id(&guard, DEPT96), "dept96");
        assert_eq!(zone_name_by_id(&guard, DEPT772), "dept772");
        assert_eq!(zone_name_by_id(&guard, DEPT5146), "dept5146");
        assert_eq!(zone_name_by_id(&guard, 0), "");

        // Build filters and verify exact selection & wire rendering via TraceHub.
        let mut req96 = crate::protocol::TraceControlRequest::default();
        req96.zone = "dept96".to_string();
        let f96 = build_trace_filter(&guard, &req96).expect("dept96 filter");
        assert_eq!(f96.ingress_zone_id, DEPT96);
        assert!(f96.matches(
            10,
            10,
            DEPT96,
            6,
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            1000,
            443,
        ));
        assert!(!f96.matches(
            11,
            11,
            DEPT772,
            6,
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            1000,
            443,
        ));

        let mut req5146 = crate::protocol::TraceControlRequest::default();
        req5146.zone = "dept5146".to_string();
        let f5146 = build_trace_filter(&guard, &req5146).expect("dept5146 filter");
        assert_eq!(f5146.ingress_zone_id, DEPT5146);
        assert!(f5146.matches(
            12,
            12,
            DEPT5146,
            6,
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            1000,
            443,
        ));
        assert!(
            !f5146.matches(
                10,
                10,
                DEPT96,
                6,
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                1000,
                443,
            ),
            "dept5146 (low16=0) must never act as wildcard"
        );

        // Empty selector remains unrestricted match-all.
        let f_any = build_trace_filter(
            &guard,
            &crate::protocol::TraceControlRequest::default(),
        )
        .expect("empty zone filter");
        assert_eq!(f_any.ingress_zone_id, 0);
        for zid in [DEPT96, DEPT772, DEPT5146] {
            assert!(f_any.matches(
                10,
                10,
                zid,
                6,
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                1000,
                443,
            ));
        }

        // End-to-end snapshot wire labels preserve distinct ingress/egress names.
        guard.afxdp.observability.arm_trace(
            TraceSessionConfig {
                filter: f_any,
                max_packets: 4,
                timeout_secs: 30,
            },
            10_000_000_000,
        );
        let mut b = guard
            .afxdp
            .observability
            .maybe_start_trace_packet(
                10_000_001_000,
                0,
                10,
                10,
                0,
                0,
                DEPT772,
                6,
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                1000,
                443,
                64,
            )
            .expect("trace packet");
        b.record_policy(
            crate::afxdp::trace::TraceStageOutcome::Permit,
            1,
            DEPT5146,
        );
        assert!(guard.afxdp.observability.commit_trace(b, 10_000_002_000));
        let mut resp = ControlResponse::default();
        attach_trace_snapshot(&guard, 10_000_003_000, &mut resp);
        let records = resp
            .observability
            .expect("observability")
            .trace
            .expect("trace")
            .records;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].ingress_zone, "dept772");
        assert_eq!(records[0].egress_zone, "dept5146");
    }
}

#[test]
fn trace_zone_id_lookup_prefers_named_zones_and_rejects_zero_19862() {
    const DEPT5146: u32 = 4_065_525_760; // low16 = 0
    const NAMED_ZERO_ID: u32 = 0x1357_9bdf;
    const NAMED_100_ID: u32 = 0x2468_ace0;

    // 1. Without a configured zone named "0", zone="0" fails closed (never wildcard).
    let mut snap_no_zero = crate::protocol::ConfigSnapshot::default();
    snap_no_zero.zones.push(crate::protocol::ZoneSnapshot {
        name: "100".to_string(),
        id: NAMED_100_ID,
        ..Default::default()
    });
    let guard_no_zero = ServerState {
        status: crate::protocol::ProcessStatus::default(),
        snapshot: Some(snap_no_zero),
        afxdp: crate::afxdp::Coordinator::new(),
        state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };
    assert_eq!(zone_id_by_name(&guard_no_zero, "0"), None);
    let mut req_zero = crate::protocol::TraceControlRequest::default();
    req_zero.zone = "0".to_string();
    assert!(
        build_trace_filter(&guard_no_zero, &req_zero).is_err(),
        "explicit zone=\"0\" must fail closed rather than acting as wildcard"
    );
    // Configured numeric-named zone "100" resolves to its StableZoneID, not raw 100.
    assert_eq!(zone_id_by_name(&guard_no_zero, "100"), Some(NAMED_100_ID));
    // Explicit nonzero numeric u32 ID string (including low16 == 0) still resolves.
    assert_eq!(
        zone_id_by_name(&guard_no_zero, &DEPT5146.to_string()),
        Some(DEPT5146)
    );
    assert_eq!(zone_id_by_name(&guard_no_zero, "42"), Some(42));
    // Empty selector remains the sole wildcard case.
    assert_eq!(zone_id_by_name(&guard_no_zero, ""), Some(0));

    // 2. Configured zone literally named "0" resolves to its nonzero StableZoneID.
    let mut snap_named_zero = crate::protocol::ConfigSnapshot::default();
    snap_named_zero.zones.push(crate::protocol::ZoneSnapshot {
        name: "0".to_string(),
        id: NAMED_ZERO_ID,
        ..Default::default()
    });
    let guard_named_zero = ServerState {
        status: crate::protocol::ProcessStatus::default(),
        snapshot: Some(snap_named_zero),
        afxdp: crate::afxdp::Coordinator::new(),
        state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };
    assert_eq!(
        zone_id_by_name(&guard_named_zero, "0"),
        Some(NAMED_ZERO_ID)
    );

    // 3. Configured zone named "0" with malformed id==0 fails closed (never falls through).
    let mut snap_bad_zero = crate::protocol::ConfigSnapshot::default();
    snap_bad_zero.zones.push(crate::protocol::ZoneSnapshot {
        name: "100".to_string(),
        id: 0,
        ..Default::default()
    });
    let guard_bad_zero = ServerState {
        status: crate::protocol::ProcessStatus::default(),
        snapshot: Some(snap_bad_zero),
        afxdp: crate::afxdp::Coordinator::new(),
        state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };
    assert_eq!(zone_id_by_name(&guard_bad_zero, "100"), None);
}

#[test]
fn trace_and_capture_share_discovery_including_bridge_domain_irb_and_binding_fallback_19864() {
    let mut snap = crate::protocol::ConfigSnapshot::default();
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0.20".to_string(),
            linux_name: "ge-0-0-0.20".to_string(),
            parent_linux_name: "ge-0-0-0".to_string(),
            ifindex: 20,
            parent_ifindex: 5,
            vlan_id: 20,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/0".to_string(),
            linux_name: "ge-0-0-0".to_string(),
            ifindex: 5,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/0.10".to_string(),
            linux_name: "ge-0-0-0.10".to_string(),
            parent_linux_name: "ge-0-0-0".to_string(),
            ifindex: 10,
            parent_ifindex: 5,
            vlan_id: 10,
            ..Default::default()
        },
    ];
    snap.bridge_domains
        .push(crate::protocol::BridgeDomainSnapshot {
            name: "bd100".to_string(),
            routing_interface: "irb.100".to_string(),
            irb_ifindex: 60100,
            ..Default::default()
        });
    let mut status = crate::protocol::ProcessStatus::default();
    status.bindings.push(crate::protocol::BindingStatus {
        interface: "ens9".to_string(),
        ifindex: 99,
        ..Default::default()
    });
    let guard = ServerState {
        status,
        snapshot: Some(snap),
        afxdp: crate::afxdp::Coordinator::new(),
        state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };

    // 1. Bridge-domain-only IRB resolves identically in both capture and trace,
    //    and `build_trace_filter` accepts its name and matches BVI-stamped packets.
    let (cap_irb, cap_irb_vlan) = resolve_capture_interface_scope(&guard, "irb.100");
    let (trace_irb, trace_irb_parent) = resolve_trace_interface_scope(&guard, "irb.100");
    assert_eq!(cap_irb, vec![60100]);
    assert!(!cap_irb_vlan.active);
    assert_eq!(trace_irb, vec![60100]);
    assert_eq!(trace_irb_parent, 0);

    let trace_req = TraceControlRequest {
        interface: "irb.100".to_string(),
        ..Default::default()
    };
    let trace_filter =
        build_trace_filter(&guard, &trace_req).expect("trace must accept bridge-domain IRB");
    assert!(trace_filter.matches_ingress_interface(60100, 5));
    assert!(!trace_filter.matches_ingress_interface(5, 5));
    assert!(!trace_filter.matches_ingress_interface(10, 5));

    // 2. Binding-only fallback works identically across both selectors.
    let (cap_bind, cap_bind_vlan) = resolve_capture_interface_scope(&guard, "ens9");
    let (trace_bind, trace_bind_parent) = resolve_trace_interface_scope(&guard, "ens9");
    assert_eq!(cap_bind, vec![99]);
    assert!(!cap_bind_vlan.active);
    assert_eq!(trace_bind, vec![99]);
    assert_eq!(trace_bind_parent, 99);

    // 3. Reversed/mixed row order + Junos/Linux aliases keep distinct consumer semantics:
    //    capture retains VLAN filter + parent binding; trace retains exact child (parent=0).
    for alias in ["ge-0/0/0.10", "ge-0-0-0.10"] {
        let (cap_c, cap_c_vlan) = resolve_capture_interface_scope(&guard, alias);
        assert!(cap_c.contains(&10) && cap_c.contains(&5));
        assert!(cap_c_vlan.active && cap_c_vlan.outer_vid == 10);

        let (tr_c, tr_c_parent) = resolve_trace_interface_scope(&guard, alias);
        assert_eq!(tr_c, vec![10]);
        assert_eq!(tr_c_parent, 0);
    }
    for alias in ["ge-0/0/0", "ge-0-0-0"] {
        let (cap_p, cap_p_vlan) = resolve_capture_interface_scope(&guard, alias);
        assert!(cap_p.contains(&5) && cap_p.contains(&10) && cap_p.contains(&20));
        assert!(!cap_p_vlan.active);

        let (tr_p, tr_p_parent) = resolve_trace_interface_scope(&guard, alias);
        assert_eq!(tr_p_parent, 5);
        assert!(tr_p.contains(&5) && tr_p.contains(&10) && tr_p.contains(&20));
    }
}

#[test]
fn response_inventory_index_matches_precedence_dedupes_lookups_and_sees_refresh_19865() {
    let mut snap = crate::protocol::ConfigSnapshot::default();
    snap.interfaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/0.10".to_string(),
            linux_name: "ge-0-0-0.10".to_string(),
            parent_linux_name: "ge-0-0-0".to_string(),
            ifindex: 10,
            parent_ifindex: 5,
            vlan_id: 10,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: String::new(),
            linux_name: "eth-linux-only".to_string(),
            ifindex: 11,
            ..Default::default()
        },
    ];
    snap.bridge_domains
        .push(crate::protocol::BridgeDomainSnapshot {
            name: "bd100".to_string(),
            routing_interface: "irb.100".to_string(),
            irb_ifindex: 60100,
            ..Default::default()
        });
    snap.zones = vec![
        crate::protocol::ZoneSnapshot {
            name: "trust".to_string(),
            id: 1,
            ..Default::default()
        },
        crate::protocol::ZoneSnapshot {
            name: "untrust".to_string(),
            id: 2,
            ..Default::default()
        },
    ];
    let mut status = crate::protocol::ProcessStatus::default();
    status.bindings.push(crate::protocol::BindingStatus {
        interface: "ens9".to_string(),
        ifindex: 99,
        ..Default::default()
    });
    let mut guard = ServerState {
        status,
        snapshot: Some(snap),
        afxdp: crate::afxdp::Coordinator::new(),
        state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };

    // Full 1024-record batch across all precedence tiers + repeated unknown IDs.
    let iface_ids = [0, 10, 11, 5, 60100, 99, 7777, 8888];
    let zone_ids = [0u32, 1, 2, 55, 66];
    {
        let mut idx = ResponseInventoryIndex::build(&guard);
        for i in 0..1024 {
            let ifx = iface_ids[i % iface_ids.len()];
            let z = zone_ids[i % zone_ids.len()];
            assert_eq!(
                idx.interface_name(ifx),
                interface_name_for_ifindex(&guard, ifx),
                "interface label parity mismatch for ifindex={ifx}"
            );
            assert_eq!(
                idx.zone_name(z),
                zone_name_by_id(&guard, z),
                "zone label parity mismatch for zone_id={z}"
            );
        }
        assert_eq!(idx.inventory_builds, 1);
        assert_eq!(
            idx.unknown_iface_formats, 2,
            "repeated unknown ifindexes must format only once per distinct ID per response"
        );
        assert_eq!(
            idx.unknown_zone_formats, 2,
            "repeated unknown zone IDs must format only once per distinct ID per response"
        );
    }

    // Subsequent response sees mutated inventory immediately (no cross-response staleness).
    let snap_mut = guard.snapshot.as_mut().unwrap();
    snap_mut.interfaces[0].name = "ge-0/0/0.10-renamed".to_string();
    snap_mut.zones[0].name = "trust-v2".to_string();
    let mut next_idx = ResponseInventoryIndex::build(&guard);
    assert_eq!(next_idx.interface_name(10), "ge-0/0/0.10-renamed");
    assert_eq!(next_idx.zone_name(1), "trust-v2");
}
