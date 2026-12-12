// slow-path reinjection, forward-build-failure handling, and disposition/screen/syn-cookie counters.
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

#[test]
fn maybe_reinject_slow_path_ignores_forward_candidate_disposition() {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(1, 1, 1, 1),
        64,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let mut area = MmapArea::new(4096).expect("mmap");
    area.slice_mut(0, frame.len())
        .expect("slice")
        .copy_from_slice(&frame);
    let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));

    let binding = BindingIdentity {
        slot: 3,
        queue_id: 2,
        worker_id: 1,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: 5,
    };
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 6,
            tx_ifindex: 6,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: Some([6, 7, 8, 9, 10, 11]),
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

    maybe_reinject_slow_path(
        &binding,
        &live,
        None,
        &local_tunnel_reinjectors,
        &area,
        XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        decision,
        false,
        &recent_exceptions,
        &ForwardingState::default(),
    );

    assert_eq!(live.slow_path_packets.load(Ordering::Relaxed), 0);
    assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 0);
    assert!(recent_exceptions.lock().expect("exceptions").is_empty());
}

// #1913: the slow-path eligibility predicate is the single source of
// truth for which dispositions may be reinjected to the kernel slow
// path. PolicyDenied / HAInactive / DiscardRoute (and the
// forward/fabric dispositions) MUST be rejected so a zone-policy DENY is
// not silently bypassed on the cold path.
#[test]
fn slow_path_eligibility_predicate_allow_list() {
    use ForwardingDisposition::*;
    // Eligible: terminate locally or defer to the kernel FIB.
    assert!(LocalDelivery.is_slow_path_eligible());
    assert!(NoRoute.is_slow_path_eligible());
    assert!(MissingNeighbor.is_slow_path_eligible());
    // NOT eligible: must drop, never reinject.
    assert!(!PolicyDenied.is_slow_path_eligible());
    assert!(!HAInactive.is_slow_path_eligible());
    assert!(!DiscardRoute.is_slow_path_eligible());
    // #6664: NextTableUnsupported left the allow-list. Unlike NoRoute it is
    // NOT transient -- no FIB refresh resolves an over-deep or cyclic
    // next-table chain -- so reinjecting it was a STANDING zone-policy bypass
    // for that config rather than a window, and the #7409 "do not black-hole a
    // destination the kernel can still reach" argument does not reach it.
    assert!(!NextTableUnsupported.is_slow_path_eligible());
    // Forward/fabric dispositions never reach the generic slow path.
    assert!(!ForwardCandidate.is_slow_path_eligible());
    assert!(!FabricRedirect.is_slow_path_eligible());
}

// #1913: the filtered wrapper must drop (no enqueue, no exception,
// no drop-counter bump) for every should-drop disposition. Exercises
// the shared predicate via maybe_reinject_slow_path with a valid frame
// so the only thing keeping the packet out of the slow path is the
// disposition filter.
#[test]
fn maybe_reinject_slow_path_drops_ineligible_dispositions() {
    for disposition in [
        ForwardingDisposition::PolicyDenied,
        ForwardingDisposition::HAInactive,
        ForwardingDisposition::DiscardRoute,
    ] {
        let frame = build_icmp_echo_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(1, 1, 1, 1),
            64,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let mut area = MmapArea::new(4096).expect("mmap");
        area.slice_mut(0, frame.len())
            .expect("slice")
            .copy_from_slice(&frame);
        let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));

        let binding = BindingIdentity {
            slot: 3,
            queue_id: 2,
            worker_id: 1,
            interface: Arc::<str>::from("ge-0-0-1"),
            ifindex: 5,
        };
        let live = BindingLiveState::new();
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let meta = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            l3_offset: 14,
            l4_offset: 34,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_ICMP,
            ..UserspaceDpMeta::default()
        };
        let decision = SessionDecision {
            resolution: ForwardingResolution {
                source_ifindex: 0,
                disposition,
                local_ifindex: 0,
                egress_ifindex: 6,
                tx_ifindex: 6,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
                src_mac: Some([6, 7, 8, 9, 10, 11]),
                tx_vlan_id: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };

        maybe_reinject_slow_path(
            &binding,
            &live,
            None,
            &local_tunnel_reinjectors,
            &area,
            XdpDesc {
                addr: 0,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
            decision,
            false,
            &recent_exceptions,
            &ForwardingState::default(),
        );

        assert_eq!(
            live.slow_path_packets.load(Ordering::Relaxed),
            0,
            "{disposition:?} must not be enqueued to the slow path",
        );
        assert_eq!(
            live.slow_path_drops.load(Ordering::Relaxed),
            0,
            "{disposition:?} is filtered before any drop accounting",
        );
        assert!(
            recent_exceptions.lock().expect("exceptions").is_empty(),
            "{disposition:?} filtered cleanly with no exception",
        );
    }
}

#[test]
fn maybe_reinject_slow_path_records_extract_failure_for_invalid_desc() {
    let area = MmapArea::new(128).expect("mmap");
    let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let binding = BindingIdentity {
        slot: 3,
        queue_id: 2,
        worker_id: 1,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: 5,
    };
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::NoRoute,
            local_ifindex: 0,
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
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    // Addr beyond the registered UMEM length forces an extract failure.
    maybe_reinject_slow_path(
        &binding,
        &live,
        None,
        &local_tunnel_reinjectors,
        &area,
        XdpDesc {
            addr: 512,
            len: 96,
            options: 0,
        },
        meta,
        decision,
        false,
        &recent_exceptions,
        &ForwardingState::default(),
    );

    assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 1);
    let exceptions = recent_exceptions.lock().expect("exceptions");
    let last = exceptions.back().expect("exception recorded");
    assert_eq!(last.reason, "slow_path_extract_failed");
    assert_eq!(last.packet_length, 96);
}

#[test]
fn maybe_reinject_slow_path_from_frame_records_unavailable() {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(1, 1, 1, 1),
        64,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let binding = BindingIdentity {
        slot: 7,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-2"),
        ifindex: 6,
    };
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::NoRoute,
            local_ifindex: 0,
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
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };

    maybe_reinject_slow_path_from_frame(
        &binding,
        &live,
        None,
        &local_tunnel_reinjectors,
        &frame,
        meta,
        decision,
        false,
        &recent_exceptions,
        "forward_build_slow_path",
        &ForwardingState::default(),
    );

    assert_eq!(live.slow_path_packets.load(Ordering::Relaxed), 0);
    assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 1);
    let exceptions = recent_exceptions.lock().expect("exceptions");
    let last = exceptions.back().expect("exception recorded");
    assert_eq!(last.reason, "slow_path_unavailable");
    assert_eq!(last.ifindex, 6);
}

/// #11326: a generic TUN loses the original iif. Stamped NoRoute remains
/// terminal, and every non-tunnel MissingNeighbor copy must be refused even
/// when it is an unstamped MAIN-table decision: q0 is marked and the kernel
/// would otherwise accept it and look up the packet without the original
/// ingress selectors. The LocalDelivery control remains TUN-eligible.
#[test]
fn route_identity_is_dropped_before_any_slow_path_outlet_11326() {
    use crate::slowpath::SlowPathReinjector;

    for (disposition, outlet, table_domain, table_check, want_drop) in [
        (
            ForwardingDisposition::MissingNeighbor,
            crate::afxdp::tx::dispatch::SlowPathOutlet::Adjudicated,
            123,
            456,
            true,
        ),
        (
            ForwardingDisposition::NoRoute,
            crate::afxdp::tx::dispatch::SlowPathOutlet::Delegated,
            123,
            456,
            true,
        ),
        (
            ForwardingDisposition::MissingNeighbor,
            crate::afxdp::tx::dispatch::SlowPathOutlet::Adjudicated,
            0,
            0,
            true,
        ),
        (
            ForwardingDisposition::LocalDelivery,
            crate::afxdp::tx::dispatch::SlowPathOutlet::Trusted,
            0,
            0,
            false,
        ),
    ] {
        let frame = build_icmp_echo_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(1, 1, 1, 1),
            64,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let binding = BindingIdentity {
            slot: 7,
            queue_id: 0,
            worker_id: 0,
            interface: Arc::<str>::from("ge-0-0-2"),
            ifindex: 6,
        };
        let live = BindingLiveState::new();
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let meta = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            l3_offset: 14,
            l4_offset: 34,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_ICMP,
            ..UserspaceDpMeta::default()
        };
        let decision = SessionDecision {
            resolution: ForwardingResolution {
                source_ifindex: 0,
                disposition,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
                src_mac: Some([6, 7, 8, 9, 10, 11]),
                tx_vlan_id: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: table_domain,
            install_table_check: table_check,
        };
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));

        let accepted = maybe_reinject_slow_path_from_frame_with_outlet(
            &binding,
            &live,
            Some(&reinjector),
            &local_tunnel_deliveries,
            &frame,
            meta,
            decision,
            outlet,
            None,
            &recent_exceptions,
            "issue_11326",
            &ForwardingState::default(),
        );
        assert_eq!(accepted, !want_drop);
        if want_drop {
            assert_eq!(live.slow_path_packets.load(Ordering::Relaxed), 0);
            assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 1);
            assert_eq!(reinjector.status().queued_packets, 0);
            assert_eq!(reinjector.delegated_status().queued_packets, 0);
            assert!(reinjector.test_enqueued_delegated().is_empty());
            let exceptions = recent_exceptions.lock().expect("exceptions");
            assert_eq!(
                exceptions.back().expect("slow-path exception").reason(),
                "slow_path_ingress_identity_lost"
            );
        } else {
            assert_eq!(live.slow_path_packets.load(Ordering::Relaxed), 1);
            assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 0);
            assert_eq!(reinjector.status().queued_packets, 1);
            assert_eq!(reinjector.test_enqueued_delegated(), vec![false]);
            assert!(recent_exceptions.lock().expect("exceptions").is_empty());
        }
    }
}

#[test]
fn handle_forward_build_failure_records_build_and_slow_path_failures() {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(1, 1, 1, 1),
        64,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let binding = BindingIdentity {
        slot: 7,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-2"),
        ifindex: 6,
    };
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::NoRoute,
            local_ifindex: 0,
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
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut dbg = DebugPollCounters::default();
    let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));

    handle_forward_build_failure(
        &binding,
        &live,
        None,
        &local_tunnel_reinjectors,
        &recent_exceptions,
        &mut dbg,
        6,
        frame.len() as u32,
        &frame,
        meta,
        decision,
        true,
        &ForwardingState::default(),
    );

    assert_eq!(dbg.build_fail, 1);
    assert_eq!(
        live.forward_build_failures.load(Ordering::Relaxed),
        1,
        "#15941 exported mirror"
    );
    assert_eq!(live.slow_path_packets.load(Ordering::Relaxed), 0);
    assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 1);
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|entry| entry.reason().to_string())
        .collect();
    assert_eq!(
        reasons,
        vec!["forward_build_failed", "slow_path_unavailable"]
    );
}

/// #11326: a stamped ForwardCandidate build/enqueue fallback also reaches the
/// shared identity gate; it must not turn an explicit table decision into a
/// MAIN-table lookup through xpf-usp1.
#[test]
fn stamped_route_identity_build_failure_does_not_reinject_11326() {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(1, 1, 1, 1),
        64,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let binding = BindingIdentity {
        slot: 7,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-2"),
        ifindex: 6,
    };
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: Some([6, 7, 8, 9, 10, 11]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 123,
        install_table_check: 456,
    };
    let mut dbg = DebugPollCounters::default();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));

    handle_forward_build_failure(
        &binding,
        &live,
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        12,
        frame.len() as u32,
        &frame,
        meta,
        decision,
        true,
        &ForwardingState::default(),
    );

    assert_eq!(dbg.build_fail, 1);
    assert_eq!(live.slow_path_packets.load(Ordering::Relaxed), 0);
    assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 1);
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|entry| entry.reason().to_string())
        .collect();
    assert_eq!(
        reasons,
        vec!["forward_build_failed", "slow_path_ingress_identity_lost"]
    );
}

#[test]
fn handle_forward_build_failure_without_fallback_only_records_build_failure() {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(1, 1, 1, 1),
        64,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let binding = BindingIdentity {
        slot: 7,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-2"),
        ifindex: 6,
    };
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: Some([6, 7, 8, 9, 10, 11]),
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
    let mut dbg = DebugPollCounters::default();
    let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));

    handle_forward_build_failure(
        &binding,
        &live,
        None,
        &local_tunnel_reinjectors,
        &recent_exceptions,
        &mut dbg,
        12,
        frame.len() as u32,
        &frame,
        meta,
        decision,
        false,
        &ForwardingState::default(),
    );

    assert_eq!(dbg.build_fail, 1);
    assert_eq!(live.slow_path_packets.load(Ordering::Relaxed), 0);
    assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 0);
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|entry| entry.reason().to_string())
        .collect();
    assert_eq!(reasons, vec!["forward_build_failed"]);
}

/// #1946: a FabricRedirect frame whose forward-frame build/enqueue failed
/// must NOT be raw-reinjected to the local kernel slow path (a
/// cross-chassis L2 redirect is not kernel-FIB routable — wrong-path /
/// conntrack-poison hazard). It is dropped fail-closed and counted on the
/// shared `fabric_redirect_unsendable_drops` counter with a distinct
/// `fabric_redirect_build_failed` exception, even when
/// `fallback_to_slow_path == true`.
#[test]
fn handle_forward_build_failure_drops_fabric_redirect_fail_closed() {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(1, 1, 1, 1),
        64,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let binding = BindingIdentity {
        slot: 7,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-2"),
        ifindex: 6,
    };
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::FabricRedirect,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: Some([6, 7, 8, 9, 10, 11]),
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
    let mut dbg = DebugPollCounters::default();
    let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));

    // `slow_path = None` would make even an eligible disposition record a
    // `slow_path_unavailable` drop; pass None so that, if the gate were
    // ever removed, the reasons vector would differ from the expected
    // fail-closed sequence and the test would catch the regression.
    handle_forward_build_failure(
        &binding,
        &live,
        None,
        &local_tunnel_reinjectors,
        &recent_exceptions,
        &mut dbg,
        12,
        frame.len() as u32,
        &frame,
        meta,
        decision,
        true,
        &ForwardingState::default(),
    );

    assert_eq!(dbg.build_fail, 1);
    assert_eq!(
        live.fabric_redirect_unsendable_drops
            .load(Ordering::Relaxed),
        1
    );
    // Fail-closed: no slow-path reinjection of any kind.
    assert_eq!(live.slow_path_packets.load(Ordering::Relaxed), 0);
    assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 0);
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|entry| entry.reason().to_string())
        .collect();
    assert_eq!(
        reasons,
        vec!["forward_build_failed", "fabric_redirect_build_failed"]
    );
}

/// #1946 regression guard: the FabricRedirect gate in
/// `handle_forward_build_failure` must be disposition-specific.
/// `ForwardCandidate` IS a route the kernel FIB may legitimately serve,
/// so it must STILL reinject (not be caught by the fabric gate). With
/// `slow_path = None` the reinject lands on `slow_path_unavailable`,
/// proving the gate let it through.
#[test]
fn handle_forward_build_failure_still_reinjects_forward_candidate() {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(1, 1, 1, 1),
        64,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let binding = BindingIdentity {
        slot: 7,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-2"),
        ifindex: 6,
    };
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: Some([6, 7, 8, 9, 10, 11]),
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
    let mut dbg = DebugPollCounters::default();
    let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));

    handle_forward_build_failure(
        &binding,
        &live,
        None,
        &local_tunnel_reinjectors,
        &recent_exceptions,
        &mut dbg,
        12,
        frame.len() as u32,
        &frame,
        meta,
        decision,
        true,
        &ForwardingState::default(),
    );

    assert_eq!(dbg.build_fail, 1);
    // The fabric gate must NOT have caught a ForwardCandidate.
    assert_eq!(
        live.fabric_redirect_unsendable_drops
            .load(Ordering::Relaxed),
        0
    );
    // It reinjected (and dropped only because slow_path is None).
    assert_eq!(live.slow_path_drops.load(Ordering::Relaxed), 1);
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|entry| entry.reason().to_string())
        .collect();
    assert_eq!(
        reasons,
        vec!["forward_build_failed", "slow_path_unavailable"]
    );
}

#[test]
fn slow_path_accept_is_categorized_by_reason_and_disposition() {
    let live = BindingLiveState::new();

    live.record_slow_path_accept(ForwardingDisposition::MissingNeighbor, "slow_path", 128);
    live.record_slow_path_accept(
        ForwardingDisposition::NoRoute,
        "forward_build_slow_path",
        64,
    );

    assert_eq!(live.slow_path_packets.load(Ordering::Relaxed), 2);
    assert_eq!(live.slow_path_bytes.load(Ordering::Relaxed), 192);
    assert_eq!(
        live.slow_path_missing_neighbor_packets
            .load(Ordering::Relaxed),
        1
    );
}

// #1187: regression tests for DispositionCounters hot/cold accounting modes.
// Hot callers must accumulate in BatchCounters and only write to
// BindingLiveState on flush(). Cold callers must write immediately.

#[test]
fn disposition_counters_hot_accumulates_in_batch_not_live() {
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let binding = BindingIdentity {
        slot: 1,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-0"),
        ifindex: 3,
    };
    let mut counters = BatchCounters::default();

    // Before any calls: live counter must be 0, batch must be clean.
    assert_eq!(live.policy_denied_packets.load(Ordering::Relaxed), 0);
    assert!(!counters.touched);

    // Hot call — should land in batch, not in live.
    record_forwarding_disposition(
        &binding,
        DispositionCounters::Hot(&mut counters),
        ForwardingResolution {
            disposition: ForwardingDisposition::PolicyDenied,
            local_ifindex: 0,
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
        },
        64,
        None,
        None,
        &recent_exceptions,
        &Arc::new(Mutex::new(None)),
        &ForwardingState::default(),
    );

    assert_eq!(
        counters.policy_denied_packets, 1,
        "batch should hold the count"
    );
    assert_eq!(
        live.policy_denied_packets.load(Ordering::Relaxed),
        0,
        "live must not be updated before flush"
    );
    assert!(counters.touched, "touched flag must be set after hot bump");

    // After flush: batch clears, live receives the accumulated count.
    counters.flush(&live);
    assert_eq!(
        counters.policy_denied_packets, 0,
        "batch must be zero after flush"
    );
    assert_eq!(
        live.policy_denied_packets.load(Ordering::Relaxed),
        1,
        "live must receive count after flush"
    );
    assert!(!counters.touched, "touched flag must clear after flush");
}

#[test]
fn disposition_counters_cold_writes_live_immediately() {
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let binding = BindingIdentity {
        slot: 1,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-0"),
        ifindex: 3,
    };

    // Before any calls: live counter must be 0.
    assert_eq!(live.route_miss_packets.load(Ordering::Relaxed), 0);

    // Cold call — should write to live immediately, no batch involved.
    record_forwarding_disposition(
        &binding,
        DispositionCounters::Cold(&live),
        ForwardingResolution {
            disposition: ForwardingDisposition::NoRoute,
            local_ifindex: 0,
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
        },
        64,
        None,
        None,
        &recent_exceptions,
        &Arc::new(Mutex::new(None)),
        &ForwardingState::default(),
    );

    assert_eq!(
        live.route_miss_packets.load(Ordering::Relaxed),
        1,
        "cold path must update live immediately"
    );
}

#[test]
fn noroute_martian_dst_bumps_both_route_miss_and_martian() {
    let mut counters = BatchCounters::default();
    // IPv4 multicast destination that missed the FIB -> NoRoute.
    record_noroute_with_dst(&mut counters, IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)));
    assert_eq!(
        counters.route_miss_packets, 1,
        "NoRoute must bump route_miss"
    );
    assert_eq!(
        counters.martian_dropped, 1,
        "a martian destination must ALSO bump martian_dropped"
    );

    // IPv6 multicast is martian too.
    let mut counters6 = BatchCounters::default();
    record_noroute_with_dst(
        &mut counters6,
        IpAddr::V6(std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
    );
    assert_eq!(counters6.martian_dropped, 1);
}

#[test]
fn noroute_nonmartian_dst_bumps_route_miss_only() {
    let mut counters = BatchCounters::default();
    // Ordinary unicast destination -> route miss, NOT martian.
    record_noroute_with_dst(&mut counters, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 5)));
    assert_eq!(counters.route_miss_packets, 1);
    assert_eq!(
        counters.martian_dropped, 0,
        "an ordinary route miss must not be classified as martian"
    );
}

#[test]
fn is_martian_dst_classifies_all_families() {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let m = crate::afxdp::disposition::is_martian_dst;
    // IPv4 martians.
    assert!(m(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))), "v4 multicast");
    assert!(m(IpAddr::V4(Ipv4Addr::BROADCAST)), "v4 broadcast");
    assert!(m(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), "v4 unspecified");
    assert!(m(IpAddr::V4(Ipv4Addr::LOCALHOST)), "v4 loopback");
    assert!(!m(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 5))), "v4 unicast");
    // IPv6 martians (no broadcast in v6).
    assert!(m(IpAddr::V6(Ipv6Addr::UNSPECIFIED)), "v6 unspecified");
    assert!(m(IpAddr::V6(Ipv6Addr::LOCALHOST)), "v6 loopback");
    assert!(
        m(IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1))),
        "v6 multicast"
    );
    assert!(
        !m(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
        "v6 unicast"
    );
}

#[test]
fn disposition_counters_hot_screen_drops_accumulate_in_batch() {
    let live = BindingLiveState::new();
    let mut counters = BatchCounters::default();

    // Simulate the screen-check fast path directly (3 drops).
    for _ in 0..3 {
        counters.cold().screen_drops += 1;
    }

    assert_eq!(counters.cold_ref().screen_drops, 3);
    assert_eq!(
        live.screen_drops.load(Ordering::Relaxed),
        0,
        "live must be 0 before flush"
    );

    counters.flush(&live);
    assert_eq!(counters.cold_ref().screen_drops, 0, "batch must clear after flush");
    assert_eq!(
        live.screen_drops.load(Ordering::Relaxed),
        3,
        "live must receive count after flush"
    );
}

// #4477: source-NAT allocation failures accumulate in the per-poll batch, flush
// into the live atomic, and surface through snapshot() so the Go control plane
// can bridge them into GlobalCtrNATAllocFail / GlobalCtrDrops. FAIL-ON-REVERT:
// dropping the nat_alloc_fail flush block (or the snapshot field) leaves the
// live atomic / snapshot at 0 and the dead-counter observability lie returns.
#[test]
fn nat_alloc_fail_flushes_and_snapshots() {
    let live = BindingLiveState::new();
    let mut counters = BatchCounters::default();

    for _ in 0..4 {
        counters.cold().nat_alloc_fail += 1;
    }
    assert_eq!(counters.cold_ref().nat_alloc_fail, 4);
    assert_eq!(
        live.nat_alloc_fail.load(Ordering::Relaxed),
        0,
        "live must be 0 before flush"
    );

    counters.flush(&live);
    assert_eq!(counters.cold_ref().nat_alloc_fail, 0, "batch must clear after flush");
    assert_eq!(
        live.nat_alloc_fail.load(Ordering::Relaxed),
        4,
        "live must receive the count after flush"
    );

    // snapshot() must surface the live value so refresh_bindings can copy it
    // onto the wire BindingStatus.
    assert_eq!(
        live.snapshot().nat_alloc_fail,
        4,
        "snapshot must surface nat_alloc_fail for the wire bridge"
    );
}

#[test]
fn batch_counters_hot_single_writer_and_cold_touched_gating() {
    let live = BindingLiveState::new();
    let mut counters = BatchCounters::default();

    // Hot-only batch: all 14 hot counters flush via single-writer relaxed adds
    // without touching cold_touched.
    counters.touched = true;
    counters.rx_packets = 64;
    counters.rx_bytes = 64 * 1500;
    counters.rx_batches = 1;
    counters.metadata_packets = 64;
    counters.validated_packets = 64;
    counters.validated_bytes = 64 * 1500;
    counters.forward_candidate_packets = 60;
    counters.flowless_forward_packets = 4;
    counters.flowless_forward_bytes = 4 * 1500;
    counters.session_hits = 58;
    counters.session_misses = 2;
    counters.session_creates = 2;
    counters.snat_packets = 10;
    counters.dnat_packets = 5;
    assert!(!counters.cold_touched);

    counters.flush(&live);
    let snap = live.snapshot();
    assert_eq!(snap.rx_packets, 64);
    assert_eq!(snap.rx_bytes, 64 * 1500);
    assert_eq!(snap.rx_batches, 1);
    assert_eq!(snap.metadata_packets, 64);
    assert_eq!(snap.validated_packets, 64);
    assert_eq!(snap.validated_bytes, 64 * 1500);
    assert_eq!(snap.forward_candidate_packets, 60);
    assert_eq!(snap.flowless_forward_packets, 4);
    assert_eq!(snap.flowless_forward_bytes, 4 * 1500);
    assert_eq!(snap.session_hits, 58);
    assert_eq!(snap.session_misses, 2);
    assert_eq!(snap.session_creates, 2);
    assert_eq!(snap.snat_packets, 10);
    assert_eq!(snap.dnat_packets, 5);

    // Split RPC-inject counters sum cleanly into snapshot() without racing
    // worker-owned single-writer counters.
    live.inject_metadata_packets.fetch_add(3, Ordering::Relaxed);
    live.inject_validated_packets.fetch_add(2, Ordering::Relaxed);
    live.inject_validated_bytes.fetch_add(200, Ordering::Relaxed);
    live.inject_forward_candidate_packets
        .fetch_add(1, Ordering::Relaxed);
    let snap2 = live.snapshot();
    assert_eq!(snap2.metadata_packets, 67);
    assert_eq!(snap2.validated_packets, 66);
    assert_eq!(snap2.validated_bytes, 64 * 1500 + 200);
    assert_eq!(snap2.forward_candidate_packets, 61);

    // Cold mutation via `cold()` sets `cold_touched` and flushes cleanly.
    counters.cold().policy_denied_packets += 7;
    assert!(counters.cold_touched);
    counters.flush(&live);
    assert!(!counters.cold_touched);
    assert_eq!(live.policy_denied_packets.load(Ordering::Relaxed), 7);
}

#[test]
fn per_worker_purge_and_epoch_arrays_are_cache_line_padded_and_read_guarded() {
    assert_eq!(
        std::mem::size_of_val(&crate::afxdp::session_glue::INSTALL_TABLE_PURGE_NEEDED[0]),
        64
    );
    assert_eq!(
        std::mem::size_of_val(&crate::afxdp::session_glue::SESSION_DELETE_DROP_EPOCH[0]),
        64
    );
    assert_eq!(
        std::mem::size_of_val(&crate::afxdp::worker_queue::HA_TRANSITION_DEBT_EPOCH[0]),
        64
    );
    assert_eq!(
        std::mem::size_of_val(&crate::afxdp::worker_queue::SESSION_IMPORT_REPAIR_EPOCH[0]),
        64
    );

    // Use a high worker index to avoid clashing with parallel tests on worker 0.
    const TEST_WID: u32 = 61;
    let _ = crate::afxdp::session_glue::take_install_table_purge_flag(TEST_WID);
    assert!(!crate::afxdp::session_glue::has_install_table_purge_flag(
        TEST_WID
    ));
    assert!(!crate::afxdp::session_glue::take_install_table_purge_flag(
        TEST_WID
    ));
    crate::afxdp::session_glue::flag_install_table_purge(TEST_WID);
    assert!(crate::afxdp::session_glue::has_install_table_purge_flag(
        TEST_WID
    ));
    assert!(crate::afxdp::session_glue::take_install_table_purge_flag(
        TEST_WID
    ));
    assert!(!crate::afxdp::session_glue::take_install_table_purge_flag(
        TEST_WID
    ));

    let live = BindingLiveState::new();
    assert!(!live.has_delta_loss());
    assert!(!live.take_delta_loss());
    live.set_delta_loss();
    assert!(live.has_delta_loss());
    assert!(live.take_delta_loss());
    assert!(!live.has_delta_loss());
    assert!(!live.take_delta_loss());
}

// #3343: record_screen_drop bumps BOTH the aggregate and the matching
// per-reason ordinal, and the per-reason slots flush element-wise into the
// live atomics + snapshot. FAIL-ON-REVERT: dropping the per-reason bump in
// record_screen_drop (or the per-reason flush loop) leaves the asserted
// ordinals at 0.
#[test]
fn record_screen_drop_populates_per_reason_counters() {
    use crate::afxdp::zone_slot_counters::ZoneSlotMap;
    use crate::screen::screen_reason_drop_index;
    let live = BindingLiveState::new();
    let mut counters = BatchCounters::default();
    // #3651 added the per-zone flood arguments. An EMPTY slot map (every zone
    // resolves to slot 0) keeps this test scoped to the aggregate + per-reason
    // tallies it was written for, so it stays a clean over-reach guard for them.
    let no_zones = ZoneSlotMap::empty();

    counters.record_screen_drop("syn-flood", 7, &no_zones);
    counters.record_screen_drop("syn-flood", 7, &no_zones);
    counters.record_screen_drop("port-scan", 7, &no_zones);
    counters.record_screen_drop("session-limit-src", 7, &no_zones);
    counters.record_screen_drop("session-limit-dst", 7, &no_zones);
    // A reason with no published ordinal bumps only the aggregate.
    counters.record_screen_drop("syn-cookie", 7, &no_zones);

    let syn_flood = screen_reason_drop_index("syn-flood").unwrap();
    let port_scan = screen_reason_drop_index("port-scan").unwrap();
    let session_limit = screen_reason_drop_index("session-limit-src").unwrap();
    assert_eq!(
        screen_reason_drop_index("session-limit-dst").unwrap(),
        session_limit,
        "both session-limit reasons fold onto one ordinal"
    );
    assert!(screen_reason_drop_index("syn-cookie").is_none());

    assert_eq!(counters.screen_drops, 6, "aggregate counts every drop");
    assert_eq!(counters.screen_reason_drops[syn_flood], 2);
    assert_eq!(counters.screen_reason_drops[port_scan], 1);
    assert_eq!(counters.screen_reason_drops[session_limit], 2);

    counters.flush(&live);
    assert_eq!(
        counters.screen_reason_drops[syn_flood], 0,
        "batch per-reason slot clears after flush"
    );
    assert_eq!(
        live.screen_reason_drops[syn_flood].load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        live.screen_reason_drops[port_scan].load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        live.screen_reason_drops[session_limit].load(Ordering::Relaxed),
        2
    );
    assert_eq!(live.screen_drops.load(Ordering::Relaxed), 6);

    let snap = live.snapshot();
    assert_eq!(snap.screen_reason_drops[syn_flood], 2);
    assert_eq!(snap.screen_reason_drops[session_limit], 2);
}

// #3651: the SAME `record_screen_drop` call that bumps the aggregate must also
// attribute the three FLOOD reasons to the packet's ingress zone. This binds
// the production wiring, not the flood module in isolation: the per-zone tally
// has to be reachable from the one method every screen drop site calls.
//
// FAIL-ON-REVERT: delete the `record_zone_flood_drop` line from
// `BatchCounters::record_screen_drop` and both zones' asserted counts stay 0.
#[test]
fn record_screen_drop_attributes_flood_reasons_to_the_ingress_zone() {
    use crate::afxdp::flood_counters::{
        flood_counter_snapshot, flush_recorded_flood_counters, FloodCounterStore,
    };
    use crate::afxdp::zone_counters::ZoneCounterStore;
    use crate::afxdp::zone_slot_counters::ZoneSlotMap;
    const TRUST: u32 = 50675; // config::StableZoneID("trust")
    const UNTRUST: u32 = 12345;

    let store = FloodCounterStore::default();
    let (slots, caches) = ZoneSlotMap::build(&[TRUST, UNTRUST], &ZoneCounterStore::default(), &store);
    let mut counters = BatchCounters::default();

    counters.record_screen_drop("syn-flood", TRUST, &slots);
    counters.record_screen_drop("syn-flood", TRUST, &slots);
    counters.record_screen_drop("icmp-flood", TRUST, &slots);
    counters.record_screen_drop("udp-flood", UNTRUST, &slots);
    // Non-flood screen drops still bump the aggregate but must NOT land in any
    // per-zone flood family — otherwise "SYN flood events" would silently
    // include port scans.
    counters.record_screen_drop("port-scan", TRUST, &slots);
    counters.record_screen_drop("strict-syn-check", TRUST, &slots);
    flush_recorded_flood_counters(&store, &slots, &caches);

    let snap = flood_counter_snapshot(&store);
    let trust = snap
        .iter()
        .find(|s| s.zone_id == TRUST)
        .expect("trust zone must have per-zone flood counts after record_screen_drop");
    assert_eq!(
        trust.syn_flood_events, 2,
        "record_screen_drop must attribute syn-flood drops to the ingress zone"
    );
    assert_eq!(trust.icmp_flood_events, 1);
    assert_eq!(
        trust.udp_flood_events, 0,
        "udp-flood happened on a different zone"
    );

    let untrust = snap
        .iter()
        .find(|s| s.zone_id == UNTRUST)
        .expect("untrust zone must have per-zone flood counts");
    assert_eq!(untrust.udp_flood_events, 1);
    assert_eq!(untrust.syn_flood_events, 0);

    // The aggregate is unchanged by the per-zone work: all six drops counted.
    assert_eq!(counters.screen_drops, 6);
}

#[test]
fn syn_cookie_counters_hot_path_accumulate_in_batch() {
    let live = BindingLiveState::new();
    let mut counters = BatchCounters::default();

    counters.touched = true;
    counters.cold().syn_cookie_challenges = 2;
    counters.cold().syn_cookie_secret_unavailable = 3;
    counters.cold().syn_cookie_syn_ack_sent = 5;
    counters.cold().syn_cookie_ack_rst_sent = 7;
    counters.cold().syn_cookie_reply_budget_drops = 11;
    counters.cold().syn_cookie_ack_valid = 13;
    counters.cold().syn_cookie_ack_invalid = 17;
    counters.cold().syn_cookie_bypass = 19;

    counters.flush(&live);

    assert_eq!(counters.syn_cookie_challenges, 0);
    assert_eq!(counters.syn_cookie_secret_unavailable, 0);
    assert_eq!(counters.syn_cookie_syn_ack_sent, 0);
    assert_eq!(counters.syn_cookie_ack_rst_sent, 0);
    assert_eq!(counters.syn_cookie_reply_budget_drops, 0);
    assert_eq!(counters.syn_cookie_ack_valid, 0);
    assert_eq!(counters.syn_cookie_ack_invalid, 0);
    assert_eq!(counters.syn_cookie_bypass, 0);
    assert_eq!(live.syn_cookie_challenges.load(Ordering::Relaxed), 2);
    assert_eq!(
        live.syn_cookie_secret_unavailable.load(Ordering::Relaxed),
        3
    );
    assert_eq!(live.syn_cookie_syn_ack_sent.load(Ordering::Relaxed), 5);
    assert_eq!(live.syn_cookie_ack_rst_sent.load(Ordering::Relaxed), 7);
    assert_eq!(
        live.syn_cookie_reply_budget_drops.load(Ordering::Relaxed),
        11
    );
    assert_eq!(live.syn_cookie_ack_valid.load(Ordering::Relaxed), 13);
    assert_eq!(live.syn_cookie_ack_invalid.load(Ordering::Relaxed), 17);
    assert_eq!(live.syn_cookie_bypass.load(Ordering::Relaxed), 19);
}

// ── #1861: transactional forward+reverse install — interleaving pins ──
//
// Deterministic at-cap pins for every interleaving in
// docs/research/1861-install-txn/plan.md §4 that the fix targets:
// I1/I2 (refusal drops the trigger packet, rolls back SNAT, caches
// nothing), I3 (reverse never attempted without forward), I4 boundary
// (pair admitted at cap-2, refused at cap-1), I5 (failed reply repair
// still forwards, is NOT flow-cached, and self-heals below cap), I6
// (refused seed is recycled, not buffered), I14 (NAT64 refusal drops).

// #6664: NextTableUnsupported is DROPPED by the filtered wrapper and counted,
// while a NoRoute whose policy result is Permit still DELEGATES. Both halves
// are asserted in one test against the same harness because the failure this
// guards against is not "the deny does not work" -- it is "the deny was
// applied to the wrong disposition", and only the pair can see that. A change
// that denied both would satisfy a deny-only test.
//
// The two dispositions produce OPPOSITE counter signatures, which is what
// makes the assertions mutation-sensitive:
//   - filtered at the top   -> slow_path_drops == 0, no exception,
//                              next_table_unsupported_drops == 1
//   - proceeds past the top -> slow_path_drops == 1, an exception recorded
//                              (there is no reinjector in this harness),
//                              next_table_unsupported_drops == 0
// Restoring NextTableUnsupported to the allow-list flips it onto the second
// signature and reds on an assertion rather than on a build error.
#[test]
fn next_table_unsupported_is_dropped_and_counted_permit_no_route_still_delegates_6664() {
    struct Case {
        disposition: ForwardingDisposition,
        filtered: bool,
    }
    for case in [
        Case {
            disposition: ForwardingDisposition::NextTableUnsupported,
            filtered: true,
        },
        Case {
            disposition: ForwardingDisposition::NoRoute,
            filtered: false,
        },
    ] {
        let disposition = case.disposition;
        let frame = build_icmp_echo_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(1, 1, 1, 1),
            64,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let mut area = MmapArea::new(4096).expect("mmap");
        area.slice_mut(0, frame.len())
            .expect("slice")
            .copy_from_slice(&frame);
        let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));

        let binding = BindingIdentity {
            slot: 3,
            queue_id: 2,
            worker_id: 1,
            interface: Arc::<str>::from("ge-0-0-1"),
            ifindex: 5,
        };
        let live = BindingLiveState::new();
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let meta = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            l3_offset: 14,
            l4_offset: 34,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_ICMP,
            ..UserspaceDpMeta::default()
        };
        // egress_ifindex 0 mirrors what the FIB actually builds for both of
        // these dispositions (there is no egress interface), so the harness
        // is not quietly kinder to them than production is.
        let decision = SessionDecision {
            resolution: ForwardingResolution {
                source_ifindex: 0,
                disposition,
                local_ifindex: 0,
                egress_ifindex: 0,
                tx_ifindex: 0,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };

        maybe_reinject_slow_path(
            &binding,
            &live,
            None,
            &local_tunnel_reinjectors,
            &area,
            XdpDesc {
                addr: 0,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
            decision,
            false,
            &recent_exceptions,
            &ForwardingState::default(),
        );

        let drops = live.next_table_unsupported_drops.load(Ordering::Relaxed);
        let slow_path_drops = live.slow_path_drops.load(Ordering::Relaxed);
        let exception_seen = !recent_exceptions.lock().expect("exceptions").is_empty();

        if case.filtered {
            assert_eq!(
                drops, 1,
                "{disposition:?} must be counted as a fail-closed drop so the signal \
                 moves to next_table_unsupported_drops instead of vanishing with the \
                 accept-path counter it used to bump",
            );
            assert_eq!(
                slow_path_drops, 0,
                "{disposition:?} is filtered by the allow-list before any slow-path \
                 drop accounting",
            );
            assert!(
                !exception_seen,
                "{disposition:?} is filtered cleanly, with no slow-path exception",
            );
        } else {
            assert_eq!(
                drops, 0,
                "{disposition:?} must NOT be counted as a next-table drop -- the #6664 \
                 deny is scoped to one disposition, not to the slow path generally",
            );
            assert_eq!(
                slow_path_drops, 1,
                "{disposition:?} must still DELEGATE: it is a permit-result NoRoute \
                 and proceeds past the allow-list, then is only dropped here because \
                 this harness has no reinjector. If this is 0 the packet was filtered \
                 out, i.e. an uncapped/permit NoRoute stopped being slow-path eligible \
                 -- the #7409 black-hole regression.",
            );
            assert!(
                exception_seen,
                "{disposition:?} proceeded into the slow-path body, which records an \
                 exception when no reinjector is configured",
            );
        }
    }
}

// #9637/#10522 operator narrowing: only a LocalDelivery packet with a
// per-packet host-inbound gate proof may select the trusted outlet. Every
// disposition, including the current TableUnavailable arm, is delegated when
// the proof is absent; the positive LocalDelivery control remains trusted.
// Explicitly NOT an M1 killer: this mapper-only cell never calls the
// host-inbound gate, so an M1 gate mutation cannot change its inputs.
#[test]
fn reinject_host_authorized_maps_only_gated_local_delivery_to_trusted() {
    use super::tx::dispatch::reinject_host_authorized;
    use ForwardingDisposition::*;
    let all = [
        LocalDelivery,
        ForwardCandidate,
        FabricRedirect,
        HAInactive,
        PolicyDenied,
        NoRoute,
        MissingNeighbor,
        DiscardRoute,
        NextTableUnsupported,
        TableUnavailable,
    ];
    for disposition in all {
        assert!(
            !reinject_host_authorized(disposition, false),
            "{disposition:?} must delegate without a per-packet gate proof"
        );
    }
    assert!(
        reinject_host_authorized(LocalDelivery, true),
        "a gate-proven LocalDelivery must select Trusted"
    );
    for disposition in all {
        if !matches!(disposition, LocalDelivery) {
            assert!(
                !reinject_host_authorized(disposition, true),
                "{disposition:?} must remain delegated even with a gate proof"
            );
        }
    }
}

/// #10522 Cell 1 (M1 killer): drive a denied TCP/443 LocalDelivery MISS
/// through the real poll loop, host-inbound gate, and trailing reinject
/// chokepoint. The explicit lo0 ACCEPT term means an M1 admit-all mutant
/// reaches the outlet instead of being masked by a lo0 reject terminal.
#[test]
fn host_inbound_gate_to_reinject_chokepoint_is_end_to_end_10522() {
    use crate::slowpath::SlowPathReinjector;
    let mut snapshot = nat_snapshot();
    let lan = snapshot
        .zones
        .iter_mut()
        .find(|zone| zone.name == "lan")
        .expect("nat fixture lan zone");
    lan.host_inbound_system_services.clear();
    lan.host_inbound_protocols.clear();
    snapshot.flow.lo0_filter_input_v4 = "lo0-accept".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "lo0-accept".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "accept-web".to_string(),
            protocols: vec!["tcp".to_string()],
            destination_ports: vec!["443".to_string()],
            action: "accept".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 0, 61, 1),
        40000,
        443,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
    let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
    // Force deterministic outlet-local refusals after the real chokepoint
    // selects an outlet. The clean denied packet never calls either enqueue
    // path; an M1-admitted packet is refused by whichever outlet it reaches.
    reinjector.force_mtu_state_for_test(1500, 32, false);
    reinjector.force_delegated_mtu_state_for_test(32, false);

    let (batch, dbg) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &reinjector,
    );

    assert_eq!(
        reinjector.status().dropped_packets,
        0,
        "a host-inbound-denied packet must never reach Trusted",
    );
    assert_eq!(
        reinjector.delegated_status().dropped_packets,
        0,
        "a host-inbound-denied packet must never reach Delegated",
    );
    assert_eq!(dbg.local, 1, "probe must resolve through LocalDelivery");
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "DENY_ZONE TCP/443 must be stopped by host-inbound H2",
    );
}

// #9637 operator narrowing: the enqueue lands on the selected outlet's
// status object. Uses a worker-less reinjector (both channels disconnected)
// so the drop is recorded deterministically without CAP_NET_ADMIN: a
// trusted enqueue must bump the trusted status and leave the delegated one
// at zero, and vice versa. If outlet selection ever crossed, this reds.
#[test]
fn reinject_outlet_selection_records_on_matching_status() {
    use crate::slowpath::{EnqueueOutcome, SlowPathReinjector};
    // Worker-less reinjector: both channels are buffered-but-undrained, so
    // early enqueues ACCEPT invisibly. Fill each outlet to QueueFull (bounded
    // 2× capacity: the forgotten receiver never drains, so full is
    // guaranteed) — the terminal QueueFull (and any rate-limited extras)
    // must land on THAT outlet's status only. If outlet selection ever
    // crossed, the other status would move.
    let r = SlowPathReinjector::new_without_worker(1500);
    let mut trusted_full = false;
    for _ in 0..32770 {
        if matches!(r.enqueue(vec![0u8; 64]), Ok(EnqueueOutcome::QueueFull)) {
            trusted_full = true;
            break;
        }
    }
    assert!(trusted_full, "trusted outlet never reported QueueFull");
    assert!(r.status().dropped_packets >= 1);
    assert_eq!(r.delegated_status().dropped_packets, 0);
    let trusted_drops = r.status().dropped_packets;
    let mut delegated_full = false;
    for _ in 0..32770 {
        if matches!(
            r.enqueue_delegated(vec![0u8; 64]),
            Ok(EnqueueOutcome::QueueFull)
        ) {
            delegated_full = true;
            break;
        }
    }
    assert!(delegated_full, "delegated outlet never reported QueueFull");
    assert!(r.delegated_status().dropped_packets >= 1);
    assert_eq!(r.status().dropped_packets, trusted_drops);
}

// #9637/#10391 operator narrowing: the ForwardCandidate fallback must remain
// explicitly delegated, while the filtered chokepoint derives Trusted only
// after host-inbound gating. Stage 11 is covered by behavioral poll-loop cells
// below and intentionally no longer pins an Adjudicated literal.
#[test]
fn reinject_outlet_declared_per_production_site_9637() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read =
        |rel: &str| std::fs::read_to_string(root.join(rel)).expect("read reinject call site");
    let fc_src = read("src/afxdp/tx/dispatch/slow_path.rs");
    let fc_start = fc_src
        .find("if fallback_to_slow_path {")
        .expect("ForwardCandidate fallback marker");
    let fc = &fc_src[fc_start..std::cmp::min(fc_start + 1200, fc_src.len())];
    assert!(
        fc.contains("false,"),
        "FC fallback must pass literal false as host_authorized"
    );
    assert!(
        !fc.contains("reinject_host_authorized("),
        "FC fallback must not infer authorization from disposition"
    );

    let src = read("src/afxdp/poll_descriptor/mod.rs");
    let i = src
        .find("if slow_path_admit(&binding.live, decision.resolution.disposition) {")
        .expect("filtered chokepoint marker");
    let choke = &src[i..std::cmp::min(i + 2200, src.len())];
    assert!(
        choke.contains("reinject_host_authorized("),
        "filtered chokepoint must derive Trusted from the disposition mapping"
    );
    assert!(
        choke.contains("host_inbound_gate_proof"),
        "filtered chokepoint must consume the per-packet gate proof"
    );
    // Cell 3 split: the runtime unit covers helper→mapper behavior. This
    // production pin covers the owner predicate and the exempt HIT arm's
    // proof assignment; the existing #10038 family covers lo0/TTL/input
    // semantics for the exemption.
    let exempt_start = src
        .find("let solicited_exempt = foreign_arrival_zone.is_none()")
        .expect("owner-only solicited exemption marker");
    let gated_start = src
        .find("let gated = if solicited_exempt {")
        .expect("solicited gated branch marker");
    let owner_predicate = &src[exempt_start..gated_start];
    assert!(
        owner_predicate.contains("foreign_arrival_zone.is_none()")
            && owner_predicate.contains("resolved.metadata.is_reverse")
            && owner_predicate.contains("tun_origin_reverse_exempt("),
        "solicited exemption must retain the owner/reverse/TUN-origin predicate"
    );
    let branch_len = src[gated_start..]
        .find("} else {")
        .expect("ordinary HIT gated branch marker");
    let exempt_branch = &src[gated_start..gated_start + branch_len];
    assert!(
        exempt_branch.contains("host_inbound_gate_proof = true")
            && exempt_branch.contains("Some(lo0_action_for_solicited_reply("),
        "solicited exemption must produce proof in its own HIT arm"
    );
}

// #9637 F1 (operator narrowing + GPT-1): per-path outlet cells through the
// REAL primitive (`maybe_reinject_slow_path_from_frame` with a worker-less
// reinjector), not the mapping function. Each row drives one reinject class
// with the flag its production site passes and asserts the drop lands on
// THAT outlet's status — the kernel-observable fork (trusted counter vs
// destination-deny counter) starts here. Observability comes from the MTU
// admission gate (no CAP_NET_ADMIN needed): oversized-for-that-outlet
// frames refuse with MtuExceeded on exactly one status object.
//
// Rows: gated LocalDelivery → trusted (the authorized ACCEPT control);
// NoRoute (common-skew + capped + D2 tunnel-forced shape — all resolve
// NoRoute at the outlet) → delegated; ForwardCandidate (D4b build-failure
// class) → delegated; synthetic LocalDelivery with authorized=false (NAT-T
// shape) → delegated. #11326 MissingNeighbor copies are refused before outlet
// selection and are pinned by `route_identity_is_dropped_before_any_slow_path_outlet_11326`.
// A row whose outlet ever crosses reds here, not in a mapping unit test.
#[test]
fn reinject_primitive_routes_each_path_to_its_outlet_9637() {
    use crate::slowpath::SlowPathReinjector;
    use ForwardingDisposition::*;
    struct Case {
        name: &'static str,
        disposition: ForwardingDisposition,
        authorized: bool,
        frame_len: usize,
        force_trusted_live: Option<i32>,
        expect_trusted: bool,
    }
    let cases = [
        Case {
            name: "gated-LocalDelivery-trusted-ACCEPT-control",
            disposition: LocalDelivery,
            authorized: true,
            frame_len: 96,
            force_trusted_live: Some(64),
            expect_trusted: true,
        },
        Case {
            name: "NoRoute-delegated",
            disposition: NoRoute,
            authorized: false,
            frame_len: 2048,
            force_trusted_live: None,
            expect_trusted: false,
        },
        Case {
            name: "ForwardCandidate-delegated-D4b",
            disposition: ForwardCandidate,
            authorized: false,
            frame_len: 2048,
            force_trusted_live: None,
            expect_trusted: false,
        },
        Case {
            name: "synthetic-LocalDelivery-delegated-NAT-T",
            disposition: LocalDelivery,
            authorized: false,
            frame_len: 2048,
            force_trusted_live: None,
            expect_trusted: false,
        },
    ];
    for c in cases {
        let r = std::sync::Arc::new(SlowPathReinjector::new_without_worker(1500));
        if let Some(live) = c.force_trusted_live {
            r.force_mtu_state_for_test(1500, live, false);
        }
        let mut frame = build_icmp_echo_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(172, 16, 80, 8),
            64,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        frame.resize(c.frame_len, 0);
        let local_tunnel_reinjectors = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
        let binding = BindingIdentity {
            slot: 7,
            queue_id: 0,
            worker_id: 0,
            interface: Arc::<str>::from("ge-0-0-2"),
            ifindex: 6,
        };
        let live = BindingLiveState::new();
        let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
        let meta = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            l3_offset: 14,
            l4_offset: 34,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_ICMP,
            ..UserspaceDpMeta::default()
        };
        let decision = SessionDecision {
            resolution: ForwardingResolution {
                disposition: c.disposition,
                local_ifindex: 0,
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
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        maybe_reinject_slow_path_from_frame(
            &binding,
            &live,
            Some(&r),
            &local_tunnel_reinjectors,
            &frame,
            meta,
            decision,
            c.authorized,
            &recent_exceptions,
            "path-cell-9637",
            &ForwardingState::default(),
        );
        let (got_trusted, got_delegated) = (
            r.status().dropped_packets,
            r.delegated_status().dropped_packets,
        );
        if c.expect_trusted {
            assert_eq!(
                got_trusted, 1,
                "{}: trusted outlet must record the refusal",
                c.name
            );
            assert_eq!(
                got_delegated, 0,
                "{}: delegated outlet must stay quiet",
                c.name
            );
        } else {
            assert_eq!(
                got_delegated, 1,
                "{}: delegated outlet must record the refusal",
                c.name
            );
            assert_eq!(got_trusted, 0, "{}: trusted outlet must stay quiet", c.name);
        }
    }
}

/// Build a local-destination NAT-T frame with an ESP SPI immediately after
/// the UDP header. The frame is deliberately ordinary Ethernet/IPv4/UDP so
/// the production descriptor parser can derive the same flow key as the SA
/// gate.
fn build_stage11_esp_udp_frame_10516(spi: u32) -> Vec<u8> {
    let src = Ipv4Addr::new(10, 0, 61, 102);
    let dst = Ipv4Addr::new(10, 0, 61, 1);
    let mut frame = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // fixture destination filled below
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // peer source
        0x08, 0x00, // IPv4
        0x45, 0x00, 0x00, 0x00, // total length filled below
        0x00, 0x01, 0x40, 0x00, 64, PROTO_UDP, 0x00, 0x00,
    ];
    frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC);
    let payload = [
        spi.to_be_bytes().as_slice(),
        &[0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03],
    ]
    .concat();
    let total_len = 20 + 8 + payload.len();
    frame[16..18].copy_from_slice(&(total_len as u16).to_be_bytes());
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame[24..26].fill(0);
    let ip_csum = checksum16(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&40_000u16.to_be_bytes());
    frame.extend_from_slice(&4500u16.to_be_bytes());
    frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]); // UDP checksum is optional for IPv4.
    frame.extend_from_slice(&payload);
    frame
}
fn build_stage11_udp_v4_frame_10516(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut frame = vec![
        0u8, 0, 0, 0, 0, 0, // destination MAC
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // peer source MAC
        0x08, 0x00, // IPv4
        0x45, 0x00, 0x00, 0x00, // total length filled below
        0x00, 0x01, 0x40, 0x00, 64, PROTO_UDP, 0x00, 0x00,
    ];
    frame[..6].copy_from_slice(&dst_mac);
    frame[16..18].copy_from_slice(&(total_len as u16).to_be_bytes());
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame[24..26].fill(0);
    let ip_csum = checksum16(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(payload);
    frame
}

fn stage11_ipv4_udp_meta_10516(
    frame: &[u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ingress_ifindex: u32,
    src_port: u16,
    dst_port: u16,
) -> UserspaceDpMeta {
    let mut src_addr = [0u8; 16];
    src_addr[..4].copy_from_slice(&src.octets());
    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(&dst.octets());
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        flow_src_port: src_port,
        flow_dst_port: dst_port,
        flow_src_addr: src_addr,
        flow_dst_addr: dst_addr,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}
fn build_stage11_ike_v4_frame_10516(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    initiator_spi: u64,
    responder_spi: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(if dst_port == 4500 { 20 } else { 16 });
    if dst_port == 4500 {
        payload.extend_from_slice(&[0, 0, 0, 0]);
    }
    payload.extend_from_slice(&initiator_spi.to_be_bytes());
    payload.extend_from_slice(&responder_spi.to_be_bytes());
    payload.extend_from_slice(&[0; 8]);
    build_stage11_udp_v4_frame_10516(
        src,
        dst,
        src_port,
        dst_port,
        &payload,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    )
}
fn stage11_esp_udp_meta_10516(frame: &[u8]) -> UserspaceDpMeta {
    let mut src_addr = [0u8; 16];
    src_addr[..4].copy_from_slice(&[10, 0, 61, 102]);
    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(&[10, 0, 61, 1]);
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        flow_src_port: 40_000,
        flow_dst_port: 4500,
        flow_src_addr: src_addr,
        flow_dst_addr: dst_addr,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

fn build_stage11_esp_udp_v6_frame_10516(spi: u32) -> Vec<u8> {
    let src = "2001:559:8585:ef00::102"
        .parse::<Ipv6Addr>()
        .expect("v6 source fixture");
    let dst = "2001:559:8585:ef00::1"
        .parse::<Ipv6Addr>()
        .expect("v6 local fixture");
    let mut frame = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // destination filled below
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // peer source
        0x86, 0xdd, // IPv6
        0x60, 0x00, 0x00, 0x00, 0x00, 0x14, // UDP header + 12-byte ESP-in-UDP payload
        PROTO_UDP, 64,
    ];
    frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&40_000u16.to_be_bytes());
    frame.extend_from_slice(&4500u16.to_be_bytes());
    frame.extend_from_slice(&20u16.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&spi.to_be_bytes());
    frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3]);
    frame
}

fn stage11_esp_udp_v6_meta_10516(frame: &[u8]) -> UserspaceDpMeta {
    let mut src_addr = [0u8; 16];
    src_addr.copy_from_slice(
        &"2001:559:8585:ef00::102"
            .parse::<Ipv6Addr>()
            .expect("v6 source fixture")
            .octets(),
    );
    let mut dst_addr = [0u8; 16];
    dst_addr.copy_from_slice(
        &"2001:559:8585:ef00::1"
            .parse::<Ipv6Addr>()
            .expect("v6 local fixture")
            .octets(),
    );
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 62,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        flow_src_port: 40_000,
        flow_dst_port: 4500,
        flow_src_addr: src_addr,
        flow_dst_addr: dst_addr,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

fn run_stage11_frame_poll_with_options_10516(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sa_key: Option<crate::afxdp::forwarding::IpsecSaKey>,
    stale: bool,
    remove_after_seed: bool,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    crate::afxdp::forwarding::IpsecSaCounterSnapshot,
    usize,
    Vec<bool>,
    u64,
) {
    run_stage11_frame_poll_on_snapshot_with_options_10516(
        &nat_snapshot(),
        frame,
        meta,
        sa_key,
        stale,
        remove_after_seed,
    )
}
#[derive(Clone, Copy, Debug)]
struct Stage11PendingNeighWitness10516 {
    key: (i32, IpAddr),
    addr: u64,
    desc: crate::xsk_ffi::XdpDesc,
    meta: UserspaceDpMeta,
    resolution: crate::afxdp::ForwardingResolution,
    queued_ns: u64,
    probe_attempts: u8,
    pending_len: usize,
    schedule_len: usize,
    next_due_ns: Option<u64>,
    frame_matches: bool,
}

fn run_stage11_frame_poll_on_snapshot_with_options_10516(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
    sa_key: Option<crate::afxdp::forwarding::IpsecSaKey>,
    stale: bool,
    remove_after_seed: bool,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    crate::afxdp::forwarding::IpsecSaCounterSnapshot,
    usize,
    Vec<bool>,
    u64,
) {
    let (trusted, delegated, counters, recycled, queues, forwarded, _parked) =
        run_stage11_frame_poll_on_snapshot_with_options_and_park_witness_10516(
            snapshot,
            frame,
            meta,
            sa_key,
            stale,
            remove_after_seed,
        );
    (trusted, delegated, counters, recycled, queues, forwarded)
}
fn run_stage11_frame_poll_on_snapshot_with_options_and_park_witness_10516(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
    sa_key: Option<crate::afxdp::forwarding::IpsecSaKey>,
    stale: bool,
    remove_after_seed: bool,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    crate::afxdp::forwarding::IpsecSaCounterSnapshot,
    usize,
    Vec<bool>,
    u64,
    Option<Stage11PendingNeighWitness10516>,
) {
    let forwarding = build_forwarding_state(snapshot);
    forwarding.ipsec_sa.publish_empty_dump_for_test();
    if let Some(sa_key) = sa_key {
        forwarding.ipsec_sa.upsert(sa_key);
        if remove_after_seed {
            assert_eq!(
                forwarding
                    .ipsec_sa
                    .remove_dst_spi(sa_key.family, sa_key.dst, sa_key.spi),
                1,
                "DELSA fixture must remove the seeded destination/SPI"
            );
        }
    }
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    if stale {
        forwarding.ipsec_sa.mark_stale();
    }
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, meta.ingress_ifindex as i32, 0);
    binding.interface = Arc::<str>::from(match meta.ingress_ifindex {
        6 => "ge-0-0-1",
        12 => "reth0.80",
        _ => "ge-0-0-1",
    });
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    // #10648: MAC-gate witness (#10504 pattern). The NotClaimed pins below
    // (q1==0, SA counters 0, recycled==1) are identical for a pre-L3 MAC
    // recycle and a genuine Stage-11 fall-through, so without this the cell
    // survives the always-reject mutant vacuously. Fail here instead.
    assert!(
        crate::afxdp::forwarding::ingress_destination_mac_accepted(
            &forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            frame,
        ),
        "stage11 fixture dst MAC must be accepted on ingress {}",
        meta.ingress_ifindex,
    );
    let (batch, dbg) = txn_run_descriptor_inner_with_slow_path(
        &mut binding,
        &mut sessions,
        &forwarding,
        &txn_ha_state(),
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(&reinjector),
    );
    assert_eq!(
        batch.dst_mac_dropped, 0,
        "stage11 frame must pass the MAC gate, not recycle pre-L3"
    );
    assert_eq!(
        batch.validated_packets, 1,
        "stage11 frame must pass descriptor validation"
    );
    let parked =
        binding
            .pending_neigh
            .iter()
            .next()
            .map(|(key, pending)| Stage11PendingNeighWitness10516 {
                key: *key,
                addr: pending.addr,
                desc: pending.desc,
                meta: pending.meta,
                resolution: pending.decision.resolution,
                queued_ns: pending.queued_ns,
                probe_attempts: pending.probe_attempts,
                pending_len: binding.pending_neigh.len(),
                schedule_len: binding.pending_neigh_schedule.len(),
                next_due_ns: binding.pending_neigh_schedule.next_due_ns(),
                frame_matches: binding
                    .umem
                    .area()
                    .slice(pending.desc.addr as usize, pending.desc.len as usize)
                    == Some(frame),
            });
    (
        reinjector.status(),
        reinjector.delegated_status(),
        forwarding.ipsec_sa.counters.snapshot(),
        binding.scratch.scratch_recycle.len(),
        reinjector.test_enqueued_delegated(),
        dbg.tx,
        parked,
    )
}
fn run_stage11_frame_poll_with_seeded_ike_10516(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
    stale: bool,
    ike_key: crate::afxdp::forwarding::IkeExchangeKey,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    crate::afxdp::forwarding::IpsecSaCounterSnapshot,
    usize,
    Vec<bool>,
) {
    let forwarding = build_forwarding_state(snapshot);
    forwarding.ipsec_sa.publish_empty_dump_for_test();
    if stale {
        forwarding.ipsec_sa.mark_stale();
    }
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    ike_exchanges.seed(ike_key, 123_000_000_000);
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, meta.ingress_ifindex as i32, 0);
    binding.interface = Arc::<str>::from(match meta.ingress_ifindex {
        6 => "ge-0-0-1",
        12 => "reth0.80",
        _ => "ge-0-0-1",
    });
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    // #10648: MAC-gate witness (#10504 pattern). See the sibling funnel above:
    // without this, NotClaimed pins cannot distinguish a pre-L3 MAC recycle
    // from a genuine Stage-11 verdict and survive the always-reject mutant.
    assert!(
        crate::afxdp::forwarding::ingress_destination_mac_accepted(
            &forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            frame,
        ),
        "stage11 fixture dst MAC must be accepted on ingress {}",
        meta.ingress_ifindex,
    );
    let (batch, _dbg) = txn_run_descriptor_inner_with_slow_path_and_ike(
        &mut binding,
        &mut sessions,
        &forwarding,
        &txn_ha_state(),
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(&reinjector),
        &ike_exchanges,
    );
    assert_eq!(
        batch.dst_mac_dropped, 0,
        "stage11 frame must pass the MAC gate, not recycle pre-L3"
    );
    assert_eq!(
        batch.validated_packets, 1,
        "stage11 frame must pass descriptor validation"
    );
    (
        reinjector.status(),
        reinjector.delegated_status(),
        forwarding.ipsec_sa.counters.snapshot(),
        binding.scratch.scratch_recycle.len(),
        reinjector.test_enqueued_delegated(),
    )
}

fn run_stage11_frame_poll_10516(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sa_key: Option<crate::afxdp::forwarding::IpsecSaKey>,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    crate::afxdp::forwarding::IpsecSaCounterSnapshot,
    usize,
    Vec<bool>,
    u64,
) {
    run_stage11_frame_poll_with_options_10516(frame, meta, sa_key, false, false)
}

fn run_stage11_frame_poll_stale_10516(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sa_key: crate::afxdp::forwarding::IpsecSaKey,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    crate::afxdp::forwarding::IpsecSaCounterSnapshot,
    usize,
    Vec<bool>,
    u64,
) {
    run_stage11_frame_poll_with_options_10516(frame, meta, Some(sa_key), true, false)
}
fn run_stage11_frame_poll_removed_10516(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sa_key: crate::afxdp::forwarding::IpsecSaKey,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    crate::afxdp::forwarding::IpsecSaCounterSnapshot,
    usize,
    Vec<bool>,
    u64,
) {
    run_stage11_frame_poll_with_options_10516(frame, meta, Some(sa_key), false, true)
}

fn run_stage11_esp_udp_poll_10516(
    with_sa: bool,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    crate::afxdp::forwarding::IpsecSaCounterSnapshot,
    usize,
    Vec<bool>,
    u64,
) {
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1));
    let spi = 0x1122_3344;
    let frame = build_stage11_esp_udp_frame_10516(spi);
    let meta = stage11_esp_udp_meta_10516(&frame);
    let sa_key = ipsec_sa_key(dst, spi, src).expect("same-family SA fixture");
    run_stage11_frame_poll_10516(&frame, meta, with_sa.then_some(sa_key))
}

fn build_stage11_raw_v4_frame_10516(protocol: u8) -> Vec<u8> {
    let mut frame = build_stage11_esp_udp_frame_10516(0x1122_3344);
    frame[23] = protocol;
    frame[24..26].fill(0);
    let ip_csum = checksum16(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    frame
}

fn build_stage11_raw_v6_frame_10516(protocol: u8) -> Vec<u8> {
    let mut frame = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // destination filled below
        0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, // peer source MAC
        0x86, 0xdd, // IPv6
    ];
    let mut ip = [0u8; 40];
    ip[0] = 0x60;
    ip[6] = protocol;
    ip[7] = 64;
    ip[8..24].copy_from_slice(
        &"2001:559:8585:ef00::102"
            .parse::<Ipv6Addr>()
            .expect("v6 source fixture")
            .octets(),
    );
    ip[24..40].copy_from_slice(
        &"2001:559:8585:ef00::1"
            .parse::<Ipv6Addr>()
            .expect("v6 local fixture")
            .octets(),
    );
    let payload = [0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1];
    ip[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&payload);
    frame
}

fn raw_v4_meta_10516(frame: &[u8], protocol: u8) -> UserspaceDpMeta {
    let mut src_addr = [0u8; 16];
    src_addr[..4].copy_from_slice(&[10, 0, 61, 102]);
    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(&[10, 0, 61, 1]);
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 34,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol,
        flow_src_addr: src_addr,
        flow_dst_addr: dst_addr,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

fn raw_v6_meta_10516(frame: &[u8], protocol: u8) -> UserspaceDpMeta {
    let mut src_addr = [0u8; 16];
    src_addr.copy_from_slice(
        &"2001:559:8585:ef00::102"
            .parse::<Ipv6Addr>()
            .expect("v6 source fixture")
            .octets(),
    );
    let mut dst_addr = [0u8; 16];
    dst_addr.copy_from_slice(
        &"2001:559:8585:ef00::1"
            .parse::<Ipv6Addr>()
            .expect("v6 local fixture")
            .octets(),
    );
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 54,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol,
        flow_src_addr: src_addr,
        flow_dst_addr: dst_addr,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

fn raw_v4_non_first_meta_10516(frame: &[u8]) -> UserspaceDpMeta {
    let mut meta = frag_test_meta(14);
    // #10648: frag_test_meta ingresses on ifindex 10, which has no row in
    // nat_snapshot — the MAC gate fail-closes and this case recycles pre-L3,
    // pinning nothing about Stage 11. Ingress on LAN ifindex 24 per arrival
    // interface (#10504), matching the frame's LAN MAC and sibling cases.
    meta.ingress_ifindex = 24;
    meta.protocol = 255;
    meta.l4_offset = 34;
    meta.pkt_len = frame.len() as u16;
    meta.config_generation = 7;
    meta.fib_generation = 9;
    meta
}
fn build_stage11_raw_v4_non_first_frame_10516(protocol: u8) -> Vec<u8> {
    let mut frame = eth_ipv4_frag_frame(
        0x0001,
        &[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1],
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    frame[23] = protocol;
    frame
}

fn build_stage11_raw_v6_non_first_frame_10516(protocol: u8) -> Vec<u8> {
    let mut frame = eth_ipv6_frag_frame(0x0008, &[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1]);
    // #10648: eth_ipv6_frag_frame stamps the WAN MAC, but this cell ingresses
    // on LAN ifindex 24 — source the LAN MAC per arrival interface (#10504),
    // else this case recycles at the MAC gate and pins nothing about Stage 11.
    frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC);
    // #10810: the sibling v4 fragment is a LAN->WAN transit packet, so make
    // this v6 frame's source belong to LAN as well; the WAN on-link dst
    // (::200) has no neighbor row, matching the v4 MissingNeighbor case.
    frame[14 + 8..14 + 24].copy_from_slice(
        &"2001:559:8585:ef00::102"
            .parse::<Ipv6Addr>()
            .expect("v6 transit source fixture")
            .octets(),
    );
    frame[14 + 40] = protocol;
    frame
}

fn raw_v6_non_first_meta_10516(frame: &[u8]) -> UserspaceDpMeta {
    let mut meta = raw_v6_meta_10516(frame, 255);
    // #10810: keep the v6 fragment metadata consistent with its frame. The
    // whole-packet helper defaults to dst ef00::1 (the ingress interface's
    // local address), which sends a non-first fragment down LocalDelivery
    // rather than the v4 sibling's transit MissingNeighbor path.
    meta.flow_dst_addr.copy_from_slice(
        &"2001:559:8585:80::200"
            .parse::<Ipv6Addr>()
            .expect("v6 transit destination fixture")
            .octets(),
    );
    meta.l4_offset = 14 + 40 + 8;
    meta.payload_offset = meta.l4_offset;
    meta
}

#[test]
fn stage11_raw_protocol_arm_is_fail_closed_10516() {
    assert!(super::poll_descriptor::stage11_raw_protocol_requires_drop(
        PROTO_ESP
    ));
    assert!(super::poll_descriptor::stage11_raw_protocol_requires_drop(
        PROTO_AH
    ));
    assert!(!super::poll_descriptor::stage11_raw_protocol_requires_drop(
        PROTO_UDP
    ));
}

/// Raw ESP/AH and non-first fragments are flowless before Stage 11. Exercise
/// those shapes through the real descriptor poll to pin the §6.1 cell-7
/// NotClaimed verdict and no SA telemetry. Whole host-bound packets recycle
/// exactly once; transit non-first fragments PARK in neighbor-resolution
/// buffering, held by a `pending_neigh` entry containing the input UMEM
/// descriptor and bytes, with a retry/expiry schedule. The entry is the
/// positive parking evidence; `recycled == 0` and `forwarded == 0` alone
/// cannot distinguish a park from a leak or drop without recycle. This is the
/// MissingNeighbor buffer, not IP reassembly: the dataplane holds no reassembly
/// state. Flowless transit may still use an unrelated slow-path outlet after
/// Stage 11 falls through; the SA counters are the observable proof that Stage
/// 11 did not claim the packet.
///
/// #10648: the non-first cases used to ingress with unaccepted MACs and
/// recycle pre-L3, pinning the MAC gate instead of Stage 11 (the vacuity
/// #10504 closed, reopened). The funnels now witness MAC acceptance and
/// validation, the fixtures ingress per arrival interface, and each
/// disposal is pinned explicitly — a mutant that changes any disposal reds
/// here.
/// #10810: the v4-park / v6-drop asymmetry was caused by a fixture mismatch:
/// v4 metadata described a transit packet, while v6 metadata described a
/// host-bound packet even though its frame had a WAN-subnet destination.
/// Transit tails use consistent frame + meta addresses now; both families
/// take MissingNeighbor and park uniformly.
/// #10869: each park witness returns the binding-local pending entry and
/// schedule. A drop/leak-without-recycle mutant has the same negative counter
/// signature but no entry holding the actual descriptor bytes, so it reds.
#[test]
fn stage11_raw_ipsec_is_not_claimed_on_real_poll_10516() {
    let v4_esp = build_stage11_raw_v4_frame_10516(PROTO_ESP);
    let v4_ah = build_stage11_raw_v4_frame_10516(PROTO_AH);
    let v6_esp = build_stage11_raw_v6_frame_10516(PROTO_ESP);
    let v4_esp_fragment = build_stage11_raw_v4_non_first_frame_10516(PROTO_ESP);
    let v4_ah_fragment = build_stage11_raw_v4_non_first_frame_10516(PROTO_AH);
    let v6_esp_fragment = build_stage11_raw_v6_non_first_frame_10516(PROTO_ESP);
    let v6_ah_fragment = build_stage11_raw_v6_non_first_frame_10516(PROTO_AH);
    // (label, frame, meta, non-first, parked): whole packets recycle on
    // NotClaimed; transit non-first fragments park in both families (#10810).
    let cases = [
        (
            "v4 ESP",
            v4_esp,
            raw_v4_meta_10516(&build_stage11_raw_v4_frame_10516(PROTO_ESP), PROTO_ESP),
            false,
            false,
        ),
        (
            "v4 AH",
            v4_ah,
            raw_v4_meta_10516(&build_stage11_raw_v4_frame_10516(PROTO_AH), PROTO_AH),
            false,
            false,
        ),
        (
            "v6 ESP",
            v6_esp,
            raw_v6_meta_10516(&build_stage11_raw_v6_frame_10516(PROTO_ESP), PROTO_ESP),
            false,
            false,
        ),
        (
            "v4 ESP non-first fragment",
            v4_esp_fragment,
            raw_v4_non_first_meta_10516(&build_stage11_raw_v4_non_first_frame_10516(PROTO_ESP)),
            true,
            true,
        ),
        (
            "v4 AH non-first fragment",
            v4_ah_fragment,
            raw_v4_non_first_meta_10516(&build_stage11_raw_v4_non_first_frame_10516(PROTO_AH)),
            true,
            true,
        ),
        (
            "v6 ESP non-first fragment",
            v6_esp_fragment,
            raw_v6_non_first_meta_10516(&build_stage11_raw_v6_non_first_frame_10516(PROTO_ESP)),
            true,
            true,
        ),
        (
            "v6 AH non-first fragment",
            v6_ah_fragment,
            raw_v6_non_first_meta_10516(&build_stage11_raw_v6_non_first_frame_10516(PROTO_AH)),
            true,
            true,
        ),
    ];
    for (label, frame, meta, non_first, parked) in cases {
        assert!(
            parse_session_flow_from_bytes(&frame, meta).is_none(),
            "{label}: raw IPsec must remain flowless"
        );
        assert_eq!(
            crate::afxdp::frame::frame_is_non_first_fragment(&frame, meta),
            non_first,
            "{label}: fixture must have the declared fragment shape"
        );
        if non_first {
            // The flowless enforcement tuple is meta-derived. Keep the frame
            // and metadata addresses aligned so the family comparison reaches
            // the same forwarding disposition for equivalent fragments.
            let l3 = meta.l3_offset as usize;
            match meta.addr_family as i32 {
                libc::AF_INET => {
                    assert_eq!(
                        &frame[l3 + 12..l3 + 16],
                        &meta.flow_src_addr[..4],
                        "{label}: v4 source metadata must describe the frame"
                    );
                    assert_eq!(
                        &frame[l3 + 16..l3 + 20],
                        &meta.flow_dst_addr[..4],
                        "{label}: v4 destination metadata must describe the frame"
                    );
                }
                libc::AF_INET6 => {
                    assert_eq!(
                        &frame[l3 + 8..l3 + 24],
                        &meta.flow_src_addr,
                        "{label}: v6 source metadata must describe the frame"
                    );
                    assert_eq!(
                        &frame[l3 + 24..l3 + 40],
                        &meta.flow_dst_addr,
                        "{label}: v6 destination metadata must describe the frame"
                    );
                }
                family => panic!("{label}: unexpected address family {family}"),
            }
            assert_eq!(
                meta.protocol,
                u8::MAX,
                "{label}: non-first fragment metadata must keep the unknown-protocol sentinel"
            );
        }
        let (trusted, delegated, counters, recycled, queues, forwarded, parked_state) =
            run_stage11_frame_poll_on_snapshot_with_options_and_park_witness_10516(
                &nat_snapshot(),
                &frame,
                meta,
                None,
                false,
                false,
            );
        assert_eq!(delegated.queued_packets, 0, "{label}: raw packet minted q1");
        assert_eq!(
            counters.sa_miss_dropped_packets, 0,
            "{label}: SA gate consulted"
        );
        assert_eq!(
            counters.sa_snapshot_stale_deny, 0,
            "{label}: stale gate consulted"
        );
        if parked {
            assert_eq!(
                trusted.queued_packets, 0,
                "{label}: parked raw packet minted trusted q0"
            );
            assert!(
                queues.is_empty(),
                "{label}: parked raw packet was enqueued to a slow-path outlet"
            );
            assert_eq!(
                recycled, 0,
                "{label}: a parked non-first fragment holds its descriptor (a recycle here \
                 means it was dropped instead of parked)"
            );
            assert_eq!(
                forwarded, 0,
                "{label}: a parked non-first fragment must not forward (a forward here \
                 means it bypassed the neighbor-resolution hold)"
            );
            let parked_state = parked_state.expect(
                "{label}: non-recycled, non-forwarded packet must be held in pending_neigh",
            );
            assert_eq!(
                parked_state.pending_len, 1,
                "{label}: parked packet must be the sole pending-neighbor entry"
            );
            assert_eq!(
                parked_state.addr, parked_state.desc.addr,
                "{label}: pending entry must retain its UMEM descriptor"
            );
            assert_eq!(
                parked_state.desc.addr, 128,
                "{label}: pending entry must retain this poll's input descriptor"
            );
            assert_eq!(
                parked_state.desc.len as usize,
                frame.len(),
                "{label}: parked descriptor length must match the input frame"
            );
            assert_eq!(
                parked_state.meta.pkt_len as usize,
                frame.len(),
                "{label}: parked metadata must still describe the input frame"
            );
            assert_eq!(parked_state.meta.addr_family, meta.addr_family);
            assert_eq!(parked_state.meta.protocol, u8::MAX);
            assert_eq!(parked_state.meta.flow_src_addr, meta.flow_src_addr);
            assert_eq!(parked_state.meta.flow_dst_addr, meta.flow_dst_addr);
            assert!(
                parked_state.frame_matches,
                "{label}: pending descriptor must still reference the original frame bytes",
            );
            assert_eq!(
                parked_state.resolution.disposition,
                ForwardingDisposition::MissingNeighbor,
                "{label}: park witness must carry MissingNeighbor disposition"
            );
            assert_eq!(parked_state.resolution.egress_ifindex, 12);
            assert_eq!(
                parked_state.key.0, parked_state.resolution.egress_ifindex,
                "{label}: pending key must use the route egress interface"
            );
            assert_eq!(
                parked_state.key.1,
                parked_state
                    .resolution
                    .next_hop
                    .expect("pending neighbor next hop"),
                "{label}: pending key must name the unresolved route next hop"
            );
            assert_eq!(
                parked_state.key.1,
                match meta.addr_family as i32 {
                    libc::AF_INET => IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
                    libc::AF_INET6 => IpAddr::V6(
                        "2001:559:8585:80::200"
                            .parse::<Ipv6Addr>()
                            .expect("v6 pending-neighbor destination"),
                    ),
                    family => panic!("{label}: unexpected address family {family}"),
                },
                "{label}: park witness must be keyed to the unresolved on-link destination"
            );
            assert_eq!(parked_state.probe_attempts, 0);
            assert_eq!(
                parked_state.schedule_len, parked_state.pending_len,
                "{label}: parked entry must have a corresponding retry/expiry schedule"
            );
            let next_due_ns = parked_state
                .next_due_ns
                .expect("parked entry must have a scheduled retry/expiry");
            assert!(
                next_due_ns > parked_state.queued_ns,
                "{label}: park schedule must advance beyond the enqueue time"
            );
        } else {
            assert_eq!(
                recycled, 1,
                "{label}: descriptor was not recycled exactly once"
            );
            assert!(
                parked_state.is_none(),
                "{label}: a recycled whole packet must not leave a pending-neighbor park"
            );
        }
    }
}

/// The Stage-11 SA decision must be observable through the actual descriptor
/// poll arm: a NAT-T packet with no matching SA is recycled without queueing,
/// while the same packet with a positive SA snapshot reaches only the
/// delegated outlet. This is intentionally not a direct stage/helper call.
#[test]
fn stage11_esp_udp_sa_gate_runs_poll_loop_10516() {
    let (trusted_miss, delegated_miss, miss_counters, miss_recycled, miss_queues, _forwarded_miss) =
        run_stage11_esp_udp_poll_10516(false);
    assert_eq!(trusted_miss.queued_packets, 0);
    assert_eq!(delegated_miss.queued_packets, 0);
    assert_eq!(miss_recycled, 1);
    assert_eq!(miss_counters.sa_miss_dropped_packets, 1);
    assert_eq!(miss_counters.sa_miss_no_sa, 1);
    assert!(miss_queues.is_empty());

    let (trusted_hit, delegated_hit, hit_counters, hit_recycled, hit_queues, _forwarded_hit) =
        run_stage11_esp_udp_poll_10516(true);
    assert_eq!(trusted_hit.queued_packets, 0);
    assert_eq!(delegated_hit.queued_packets, 1);
    assert_eq!(hit_recycled, 1);
    assert_eq!(hit_counters.sa_miss_dropped_packets, 0);
    assert_eq!(hit_queues, vec![true]);
}
#[test]
fn stage11_ike_new_and_established_bypass_stale_sa_gate_10516() {
    let src = Ipv4Addr::new(10, 0, 61, 102);
    let dst = Ipv4Addr::new(10, 0, 61, 1);
    let initiator_spi = 0x1122_3344_5566_7788;

    let new_frame = build_stage11_ike_v4_frame_10516(src, dst, 40_000, 500, initiator_spi, 0);
    let new_meta = stage11_ipv4_udp_meta_10516(&new_frame, src, dst, 24, 40_000, 500);
    let (_, new_delegated, new_counters, new_recycled, new_queues, _forwarded) =
        run_stage11_frame_poll_with_options_10516(&new_frame, new_meta, None, true, false);
    assert_eq!(
        new_delegated.queued_packets, 1,
        "admitted NEW-IKE must delegate"
    );
    assert_eq!(new_counters.sa_miss_dropped_packets, 0);
    assert_eq!(new_counters.sa_snapshot_stale_deny, 0);
    assert_eq!(new_recycled, 1);
    assert_eq!(new_queues, vec![true]);

    let established_frame = build_stage11_ike_v4_frame_10516(
        src,
        dst,
        40_000,
        4500,
        initiator_spi,
        0x8877_6655_4433_2211,
    );
    let established_meta =
        stage11_ipv4_udp_meta_10516(&established_frame, src, dst, 24, 40_000, 4500);
    let ike_key = crate::afxdp::forwarding::IkeExchangeKey::new(
        initiator_spi,
        IpAddr::V4(src),
        IpAddr::V4(dst),
        crate::test_zone_ids::TEST_LAN_ZONE_ID,
        0,
    );
    let (_, established_delegated, established_counters, established_recycled, established_queues) =
        run_stage11_frame_poll_with_seeded_ike_10516(
            &nat_snapshot(),
            &established_frame,
            established_meta,
            true,
            ike_key,
        );
    assert_eq!(
        established_delegated.queued_packets, 1,
        "seeded established-IKE must delegate"
    );
    assert_eq!(established_counters.sa_miss_dropped_packets, 0);
    assert_eq!(established_counters.sa_snapshot_stale_deny, 0);
    assert_eq!(established_recycled, 1);
    assert_eq!(established_queues, vec![true]);
}

#[test]
fn stage11_unseeded_established_ike_is_denied_before_stale_sa_gate_10516() {
    let src = Ipv4Addr::new(10, 0, 61, 102);
    let dst = Ipv4Addr::new(10, 0, 61, 1);
    let frame = build_stage11_ike_v4_frame_10516(
        src,
        dst,
        40_000,
        4500,
        0x1122_3344_5566_7788,
        0x8877_6655_4433_2211,
    );
    let meta = stage11_ipv4_udp_meta_10516(&frame, src, dst, 24, 40_000, 4500);
    let mut denied_snapshot = nat_snapshot();
    for zone in &mut denied_snapshot.zones {
        zone.host_inbound_system_services.clear();
    }
    let (trusted, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_on_snapshot_with_options_10516(
            &denied_snapshot,
            &frame,
            meta,
            None,
            true,
            false,
        );
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert_eq!(queues, Vec::<bool>::new());
    assert_eq!(counters.sa_miss_dropped_packets, 0);
    assert_eq!(counters.sa_snapshot_stale_deny, 0);
    assert_eq!(recycled, 1);
}

#[test]
fn stage11_declared_end_rejects_v4_spi_slack_10516() {
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1));
    let spi = 0x1122_3344;
    let mut frame = build_stage11_esp_udp_frame_10516(spi);
    // Declare only the IPv4 header plus UDP header while retaining the
    // complete UDP length and matching SPI in backing UMEM slack.
    frame[16..18].copy_from_slice(&28u16.to_be_bytes());
    frame[24..26].fill(0);
    let ip_csum = checksum16(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    let meta = stage11_esp_udp_meta_10516(&frame);
    let key = ipsec_sa_key(dst, spi, src).expect("same-family SA fixture");
    let (trusted, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_10516(&frame, meta, Some(key));
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert_eq!(queues, Vec::<bool>::new());
    assert_eq!(counters.sa_miss_dropped_packets, 1);
    assert_eq!(counters.sa_miss_truncated, 1);
    assert_eq!(recycled, 1);
}
fn stage11_static_nat_to_self_snapshot_10516() -> ConfigSnapshot {
    let mut snapshot = static_nat_snapshot();
    snapshot.static_nat_rules[0].internal_ip = "192.168.1.1".to_string();
    snapshot
}

#[test]
fn stage11_static_dnat_external_sa_miss_and_hit_10516() {
    let src = Ipv4Addr::new(198, 51, 100, 10);
    let dst = Ipv4Addr::new(203, 0, 113, 10);
    let spi: u32 = 0x2233_4455;
    let payload = [
        spi.to_be_bytes().as_slice(),
        &[0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3],
    ]
    .concat();
    let frame = build_stage11_udp_v4_frame_10516(
        src,
        dst,
        40_000,
        4500,
        &payload,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = stage11_ipv4_udp_meta_10516(&frame, src, dst, 6, 40_000, 4500);
    let transit_ownership = build_forwarding_state(&static_nat_snapshot());
    assert!(
        !transit_ownership.owns_ipsec_local_destination(IpAddr::V4(dst)),
        "a static NAT to a transit host is not an XFRM-local destination"
    );
    let snapshot = stage11_static_nat_to_self_snapshot_10516();
    let ownership = build_forwarding_state(&snapshot);
    assert!(ownership.owns_configured_ip(IpAddr::V4(dst)));
    assert!(
        ownership.owns_ipsec_local_destination(IpAddr::V4(dst)),
        "static NAT to the firewall interface is an XFRM-local destination"
    );
    assert!(parse_session_flow_from_bytes(&frame, meta).is_some());
    let (_, miss_delegated, miss_counters, miss_recycled, miss_queues, _forwarded) =
        run_stage11_frame_poll_on_snapshot_with_options_10516(
            &snapshot, &frame, meta, None, false, false,
        );
    assert_eq!(miss_delegated.queued_packets, 0);
    assert_eq!(miss_counters.sa_miss_dropped_packets, 1);
    assert_eq!(miss_counters.sa_miss_no_sa, 1);
    assert_eq!(miss_recycled, 1);
    assert!(miss_queues.is_empty());

    let key = ipsec_sa_key(IpAddr::V4(dst), spi, IpAddr::V4(src))
        .expect("same-family external SA fixture");
    let (_, hit_delegated, hit_counters, hit_recycled, hit_queues, _forwarded) =
        run_stage11_frame_poll_on_snapshot_with_options_10516(
            &snapshot,
            &frame,
            meta,
            Some(key),
            false,
            false,
        );
    assert_eq!(hit_delegated.queued_packets, 1);
    assert_eq!(hit_counters.sa_miss_dropped_packets, 0);
    assert_eq!(hit_recycled, 1);
    assert_eq!(hit_queues, vec![true]);
}
#[test]
fn stage11_positive_cells_never_mint_adjudicated_q0_10516() {
    let (local_trusted, local_delegated, _, _, local_queues, _forwarded) =
        run_stage11_esp_udp_poll_10516(true);

    let src = Ipv4Addr::new(10, 0, 61, 102);
    let dst = Ipv4Addr::new(10, 0, 61, 1);
    let initiator_spi: u64 = 0x1122_3344_5566_7788;
    let new_frame = build_stage11_ike_v4_frame_10516(src, dst, 40_000, 500, initiator_spi, 0);
    let new_meta = stage11_ipv4_udp_meta_10516(&new_frame, src, dst, 24, 40_000, 500);
    let (new_trusted, new_delegated, _, _, new_queues, _forwarded) =
        run_stage11_frame_poll_with_options_10516(&new_frame, new_meta, None, true, false);

    let established_frame = build_stage11_ike_v4_frame_10516(
        src,
        dst,
        40_000,
        4500,
        initiator_spi,
        0x8877_6655_4433_2211,
    );
    let established_meta =
        stage11_ipv4_udp_meta_10516(&established_frame, src, dst, 24, 40_000, 4500);
    let established_key = crate::afxdp::forwarding::IkeExchangeKey::new(
        initiator_spi,
        IpAddr::V4(src),
        IpAddr::V4(dst),
        crate::test_zone_ids::TEST_LAN_ZONE_ID,
        0,
    );
    let (established_trusted, established_delegated, _, _, established_queues) =
        run_stage11_frame_poll_with_seeded_ike_10516(
            &nat_snapshot(),
            &established_frame,
            established_meta,
            true,
            established_key,
        );

    let external_src = Ipv4Addr::new(198, 51, 100, 10);
    let external_dst = Ipv4Addr::new(203, 0, 113, 10);
    let external_spi: u32 = 0x2233_4455;
    let external_payload = [
        external_spi.to_be_bytes().as_slice(),
        &[0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3],
    ]
    .concat();
    let external_frame = build_stage11_udp_v4_frame_10516(
        external_src,
        external_dst,
        40_000,
        4500,
        &external_payload,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let external_meta =
        stage11_ipv4_udp_meta_10516(&external_frame, external_src, external_dst, 6, 40_000, 4500);
    let external_snapshot = stage11_static_nat_to_self_snapshot_10516();
    let external_ownership = build_forwarding_state(&external_snapshot);
    assert!(
        external_ownership.owns_ipsec_local_destination(IpAddr::V4(external_dst)),
        "the external static-NAT target must resolve to a firewall interface"
    );
    let external_key = ipsec_sa_key(
        IpAddr::V4(external_dst),
        external_spi,
        IpAddr::V4(external_src),
    )
    .expect("same-family external SA fixture");
    let (external_trusted, external_delegated, _, _, external_queues, _forwarded) =
        run_stage11_frame_poll_on_snapshot_with_options_10516(
            &external_snapshot,
            &external_frame,
            external_meta,
            Some(external_key),
            false,
            false,
        );

    for (label, trusted, delegated, queues) in [
        ("SA hit", local_trusted, local_delegated, local_queues),
        ("NEW-IKE", new_trusted, new_delegated, new_queues),
        (
            "established-IKE",
            established_trusted,
            established_delegated,
            established_queues,
        ),
        (
            "external DNAT SA hit",
            external_trusted,
            external_delegated,
            external_queues,
        ),
    ] {
        assert_eq!(
            trusted.queued_packets, 0,
            "{label}: positive cell minted q0"
        );
        assert_eq!(
            delegated.queued_packets, 1,
            "{label}: positive cell did not delegate"
        );
        assert!(
            !queues.is_empty() && queues.iter().all(|delegated| *delegated),
            "{label}: positive cell minted an adjudicated q0 outlet: {queues:?}"
        );
    }
}
#[test]
fn stage11_declared_end_rejects_v6_spi_slack_10516() {
    let src = "2001:559:8585:ef00::102"
        .parse::<IpAddr>()
        .expect("v6 source fixture");
    let dst = "2001:559:8585:ef00::1"
        .parse::<IpAddr>()
        .expect("v6 local fixture");
    let spi = 0x1122_3344;
    let mut frame = build_stage11_esp_udp_v6_frame_10516(spi);
    // IPv6 payload length declares only the UDP header; the matching SPI
    // remains in backing UMEM slack after the authoritative IP end.
    frame[18..20].copy_from_slice(&8u16.to_be_bytes());
    let meta = stage11_esp_udp_v6_meta_10516(&frame);
    let key = ipsec_sa_key(dst, spi, src).expect("same-family SA fixture");
    let (trusted, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_10516(&frame, meta, Some(key));
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert_eq!(queues, Vec::<bool>::new());
    assert_eq!(counters.sa_miss_dropped_packets, 1);
    assert_eq!(counters.sa_miss_truncated, 1);
    assert_eq!(recycled, 1);
}
#[test]
fn stage11_keepalive_and_tiny_first_fragment_drop_10516() {
    let spi = 0x1122_3344;

    let mut keepalive = build_stage11_esp_udp_frame_10516(spi);
    keepalive[16..18].copy_from_slice(&29u16.to_be_bytes());
    keepalive[42] = 0xff;
    keepalive[38..40].copy_from_slice(&9u16.to_be_bytes());
    keepalive[24..26].fill(0);
    let ip_csum = checksum16(&keepalive[14..34]);
    keepalive[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    let keepalive_meta = stage11_esp_udp_meta_10516(&keepalive);
    let (_, keepalive_delegated, keepalive_counters, keepalive_recycled, queues, _forwarded) =
        run_stage11_frame_poll_10516(&keepalive, keepalive_meta, None);
    assert_eq!(keepalive_delegated.queued_packets, 0);
    assert_eq!(keepalive_counters.sa_miss_dropped_packets, 1);
    assert_eq!(keepalive_counters.sa_miss_keepalive, 1);
    assert_eq!(keepalive_recycled, 1);
    assert!(queues.is_empty());

    let mut tiny = build_stage11_esp_udp_frame_10516(spi);
    tiny[16..18].copy_from_slice(&30u16.to_be_bytes());
    tiny[20..22].copy_from_slice(&0x2000u16.to_be_bytes());
    // UDP declares the full payload, but the first fragment's IP end exposes
    // only two payload bytes; the remaining SPI word is backing slack.
    tiny[38..40].copy_from_slice(&20u16.to_be_bytes());
    tiny[24..26].fill(0);
    let ip_csum = checksum16(&tiny[14..34]);
    tiny[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    let tiny_meta = stage11_esp_udp_meta_10516(&tiny);
    let (_, tiny_delegated, tiny_counters, tiny_recycled, tiny_queues, _forwarded) =
        run_stage11_frame_poll_10516(&tiny, tiny_meta, None);
    assert_eq!(tiny_delegated.queued_packets, 0);
    assert_eq!(tiny_counters.sa_miss_dropped_packets, 1);
    assert_eq!(tiny_counters.sa_miss_truncated, 1);
    assert_eq!(tiny_recycled, 1);
    assert!(tiny_queues.is_empty());
}

#[test]
fn stage11_observed_spi_wrong_source_drops_10516() {
    let spi = 0x1122_3344;
    let mut frame = build_stage11_esp_udp_frame_10516(spi);
    frame[26..30].copy_from_slice(&[10, 0, 61, 103]);
    frame[24..26].fill(0);
    let ip_csum = checksum16(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    let mut meta = stage11_esp_udp_meta_10516(&frame);
    meta.flow_src_addr[..4].copy_from_slice(&[10, 0, 61, 103]);
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1));
    let observed_src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let key = ipsec_sa_key(dst, spi, observed_src).expect("same-family SA fixture");
    let (_, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_10516(&frame, meta, Some(key));
    assert_eq!(delegated.queued_packets, 0);
    assert_eq!(counters.sa_miss_dropped_packets, 1);
    assert_eq!(counters.sa_miss_no_sa, 1);
    assert_eq!(recycled, 1);
    assert!(queues.is_empty());
}
#[test]
fn stage11_delsa_removed_spi_drops_10516() {
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1));
    let spi = 0x1122_3344;
    let frame = build_stage11_esp_udp_frame_10516(spi);
    let meta = stage11_esp_udp_meta_10516(&frame);
    let key = ipsec_sa_key(dst, spi, src).expect("same-family SA fixture");
    let (_, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_removed_10516(&frame, meta, key);
    assert_eq!(delegated.queued_packets, 0);
    assert_eq!(counters.sa_miss_dropped_packets, 1);
    assert_eq!(counters.sa_miss_no_sa, 1);
    assert_eq!(counters.sa_snapshot_stale_deny, 0);
    assert_eq!(recycled, 1);
    assert!(queues.is_empty());
}
#[test]
fn stage11_stale_spi_drops_10516() {
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1));
    let spi = 0x1122_3344;
    let frame = build_stage11_esp_udp_frame_10516(spi);
    let meta = stage11_esp_udp_meta_10516(&frame);
    let key = ipsec_sa_key(dst, spi, src).expect("same-family SA fixture");
    let (_, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_stale_10516(&frame, meta, key);
    assert_eq!(delegated.queued_packets, 0);
    assert_eq!(counters.sa_miss_dropped_packets, 1);
    assert_eq!(counters.sa_miss_no_sa, 0);
    assert_eq!(counters.sa_snapshot_stale_deny, 1);
    assert_eq!(recycled, 1);
    assert!(queues.is_empty());
}

// #10311: neighbor MISS with a pending source translation parks the frame
// AND (pre-fix) hands a copy to the kernel slow path. The parked entry
// carries `pending_decision` (SNAT/NPTv6 merged in the MISS arm), but the
// trailing chokepoint reinjects with the ORIGINAL `decision`, whose
// `decision.nat` omits the pending translation — so the first packet(s) of
// an SNAT'd flow egress the kernel with the ORIGINAL source (SNAT bypass +
// internal-address disclosure) plus double delivery (kernel copy + later
// translated replay).
//
// The coherent disposition: a buffered frame is held for translated replay
// and must NOT also be slow-path-copied. These cells drive one SYN of an
// SNAT'd flow with an unresolved next-hop through the REAL
// `poll_binding_process_descriptor` and pin: parked exactly once,
// translated (case's source NAT), session seeded translated, no immediate
// forward, and NO slow-path copy (the txn harness wires `slow_path: None`,
// so any reinject attempt lands on `slow_path_drops` as
// `slow_path_unavailable` — pre-fix the drops assert below is 1, RED).
//
// Fail-on-revert: restore the fall-through reinject for buffered frames
// and `slow_path_drops` goes 0 -> 1 while `pending_neigh` still holds the
// sole translated replay representative; this cell goes RED.
#[derive(Clone, Copy, Debug)]
enum NeighMissNat10311 {
    /// Interface-mode SNAT (the `nat_snapshot` default rule):
    /// 10.0.61.102 -> 172.16.80.8 (egress reth0.80 address).
    InterfaceSnat,
    /// Static-NAT reverse SNAT: 10.0.61.102 -> 203.0.113.10.
    StaticSnat,
    /// NPTv6 outbound: 2001:559:8585:ef00::102 -> 2001:559:8585:80::/64.
    Nptv6,
}

fn drive_neigh_miss_10311(case: NeighMissNat10311) {
    let case_name = match case {
        NeighMissNat10311::InterfaceSnat => "iface-snat",
        NeighMissNat10311::StaticSnat => "static-snat",
        NeighMissNat10311::Nptv6 => "nptv6",
    };
    let mut snapshot = nat_snapshot();
    // Unresolved next-hop: the default routes exist but no neighbor does,
    // so resolution yields MissingNeighbor (the MISS seed path).
    snapshot.neighbors.clear();
    let v6 = matches!(case, NeighMissNat10311::Nptv6);
    match case {
        NeighMissNat10311::InterfaceSnat => {}
        NeighMissNat10311::StaticSnat => {
            // Static SNAT is the ONLY source translation: drop the
            // interface/pool rules so the parked rewrite can only come
            // from the static reverse match below.
            snapshot.source_nat_rules.clear();
            snapshot.static_nat_rules = vec![StaticNATRuleSnapshot {
                name: "static-10311".to_string(),
                from_zone: "wan".to_string(),
                external_ip: "203.0.113.10".to_string(),
                internal_ip: "10.0.61.102".to_string(),
                ..Default::default()
            }];
        }
        NeighMissNat10311::Nptv6 => {
            snapshot.nptv6_rules = vec![crate::Nptv6RuleSnapshot {
                name: "nptv6-10311".to_string(),
                from_zone: String::new(),
                internal_prefix: "2001:559:8585:ef00::/64".to_string(),
                external_prefix: "2001:559:8585:80::/64".to_string(),
            }];
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let (frame, meta) = if v6 {
        let client: std::net::Ipv6Addr = "2001:559:8585:ef00::102".parse().unwrap();
        let server: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let frame = build_txn_tcp_syn_frame_v6(
            client,
            server,
            12345,
            80,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let mut meta = txn_meta_v6(24, frame.len());
        meta.flow_src_addr = client.octets();
        meta.flow_dst_addr = server.octets();
        meta.flow_src_port = 12345;
        meta.flow_dst_port = 80;
        (frame, meta)
    } else {
        let client = Ipv4Addr::new(10, 0, 61, 102);
        let server = Ipv4Addr::new(8, 8, 8, 8);
        let frame = build_txn_tcp_syn_frame_v4(
            client,
            server,
            12345,
            443,
            TCP_FLAG_SYN,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let mut meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);
        meta.flow_src_addr[..4].copy_from_slice(&client.octets());
        meta.flow_dst_addr[..4].copy_from_slice(&server.octets());
        meta.flow_src_port = 12345;
        meta.flow_dst_port = 443;
        (frame, meta)
    };
    let (_batch, dbg, published) = txn_run_descriptor_capturing_shared(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
    );

    // ── Fixture: the MISS arm fired, seeded, and parked. ──
    assert!(
        dbg.missing_neigh >= 1,
        "{case_name}: FIXTURE must take the MissingNeighbor arm"
    );
    assert_eq!(
        sessions.len(),
        1,
        "{case_name}: permitted MISS flow seeds one session"
    );
    assert_eq!(
        binding.pending_neigh.len(),
        1,
        "{case_name}: the MISS frame parks exactly once"
    );
    assert!(
        binding.scratch.scratch_forwards.is_empty(),
        "{case_name}: a parked frame queues no immediate forward"
    );
    assert!(
        binding.scratch.scratch_recycle.is_empty(),
        "{case_name}: a parked frame is held for replay, not recycled"
    );
    // ── THE #10311 pin: no slow-path copy while parked. ──
    assert_eq!(
        binding.live.slow_path_packets.load(Ordering::Relaxed),
        0,
        "{case_name}: no slow-path accept while parked (#10311 double delivery)"
    );
    assert_eq!(
        binding.live.slow_path_drops.load(Ordering::Relaxed),
        0,
        "{case_name}: no slow-path copy while parked (#10311 untranslated egress)"
    );
    // ── The parked copy and the seed carry the pending translation. ──
    let parked = binding.pending_neigh.values().next().expect("parked entry");
    let nat = &parked.decision.nat;
    assert_eq!(nat.rewrite_dst, None, "{case_name}: no DNAT in this flow");
    match case {
        NeighMissNat10311::InterfaceSnat => {
            assert_eq!(
                nat.rewrite_src,
                Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
                "{case_name}: parked decision carries the interface-SNAT source"
            );
        }
        NeighMissNat10311::StaticSnat => {
            assert_eq!(
                nat.rewrite_src,
                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                "{case_name}: parked decision carries the static-SNAT source"
            );
        }
        NeighMissNat10311::Nptv6 => {
            assert!(nat.nptv6, "{case_name}: parked decision is NPTv6-marked");
            match nat.rewrite_src {
                Some(IpAddr::V6(translated)) => {
                    // RFC 6296 adjusts the IID, so only the /64 prefix
                    // swap is pinned, not the full address.
                    assert_eq!(
                        translated.segments()[..4],
                        [0x2001, 0x0559, 0x8585, 0x0080],
                        "{case_name}: parked source is in the NPTv6 external /64"
                    );
                    assert_ne!(
                        translated,
                        "2001:559:8585:ef00::102"
                            .parse::<std::net::Ipv6Addr>()
                            .unwrap(),
                        "{case_name}: parked source differs from the original"
                    );
                }
                other => panic!("{case_name}: expected an NPTv6 v6 rewrite, got {other:?}"),
            }
        }
    }
    let seeds: Vec<_> = published
        .iter()
        .filter(|e| e.origin == SessionOrigin::MissingNeighborSeed)
        .collect();
    assert_eq!(
        seeds.len(),
        1,
        "{case_name}: exactly one MissingNeighborSeed publish"
    );
    assert_eq!(
        seeds[0].decision.nat, parked.decision.nat,
        "{case_name}: the seed carries the same pending translation"
    );
    let pending_key = *binding.pending_neigh.keys().next().expect("pending key");
    assert_eq!(
        pending_key.1,
        if v6 {
            IpAddr::V6("2001:559:8585:80::1".parse::<std::net::Ipv6Addr>().unwrap())
        } else {
            IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))
        },
        "{case_name}: parked key uses the configured gateway"
    );
    // ── Resolve the hop and replay the parked frame through the real
    // `retry_pending_neigh` path. The egress binding deliberately owns a
    // different UMEM, so production's cross-UMEM pending_tx_local copy path
    // is exercised rather than a prepared offset alias.
    let next_hop = if v6 {
        IpAddr::V6("2001:559:8585:80::1".parse::<std::net::Ipv6Addr>().unwrap())
    } else {
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))
    };
    assert_eq!(
        pending_key.0, 12,
        "{case_name}: pending key uses the route's egress ifindex"
    );
    let mut bindings = vec![binding, BindingWorker::new_for_mirror_test(1, 0, 11, 0)];
    bindings[1].interface = Arc::<str>::from("ge-0-0-0.80");
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    learn_dynamic_neighbor(
        &forwarding,
        &dynamic_neighbors,
        12,
        80,
        next_hop,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
    );
    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut shared_recycles = Vec::new();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (ingress, right) = rest.split_first_mut().expect("ingress binding");
    assert!(
        dynamic_neighbors.get(&pending_key).is_some(),
        "{case_name}: resolved neighbor must be visible under the pending key"
    );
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
        // SAFETY: `area` points into bindings[0]'s UMEM, which outlives this
        // single-threaded retry call; the split borrows cover disjoint worker
        // state while the UMEM allocation itself is reference-counted.
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut BatchCounters::default(),
        &recent_exceptions,
        &mut debug_counters,
    );
    assert!(
        bindings[0].pending_neigh.is_empty(),
        "{case_name}: neighbor resolution drains the parked representative"
    );
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_prepared.len(),
        0,
        "{case_name}: separate UMEMs must not receive a prepared offset"
    );
    assert_eq!(
        bindings[1].tx_pipeline.pending_tx_local.len(),
        1,
        "{case_name}: exactly one translated replay reaches the egress queue \
         (prepared={}, fill={}, table_unavailable={}, tx_submit_errors={}, cross_umem={})",
        bindings[1].tx_pipeline.pending_tx_prepared.len(),
        bindings[1]
            .live
            .debug_pending_fill_frames
            .load(Ordering::Relaxed),
        bindings[1]
            .live
            .table_unavailable_packets
            .load(Ordering::Relaxed),
        bindings[1]
            .live
            .tx_submit_error_drops
            .load(Ordering::Relaxed),
        bindings[1].tx_counters.neighbor_retry_cross_umem_copies
    );
    assert_eq!(
        bindings[1].tx_counters.neighbor_retry_cross_umem_copies, 1,
        "{case_name}: replay uses exactly one cross-UMEM copy"
    );
    let replay = bindings[1]
        .tx_pipeline
        .pending_tx_local
        .front()
        .expect("translated replay request");
    assert_eq!(
        replay.bytes.len(),
        frame.len() + 4,
        "{case_name}: replay preserves the egress VLAN tag and frame payload"
    );
    if v6 {
        let expected_prefix = [0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0x00, 0x80];
        assert_eq!(
            &replay.bytes[26..34],
            &expected_prefix,
            "{case_name}: replay source carries the NPTv6 external /64"
        );
        assert_ne!(
            &replay.bytes[26..34],
            &[0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0xef, 0x00],
            "{case_name}: replay does not carry the original NPTv6 source prefix"
        );
    } else {
        let expected_source = match case {
            NeighMissNat10311::InterfaceSnat => [172, 16, 80, 8],
            NeighMissNat10311::StaticSnat => [203, 0, 113, 10],
            NeighMissNat10311::Nptv6 => unreachable!(),
        };
        assert_eq!(
            &replay.bytes[30..34],
            &expected_source,
            "{case_name}: replay source is translated, never the original LAN address"
        );
        assert_ne!(
            &replay.bytes[30..34],
            &[10, 0, 61, 102],
            "{case_name}: replay cannot egress with the original source"
        );
    }
}

#[test]
fn neigh_miss_iface_snat_suppresses_slow_path_copy_while_parked_10311() {
    drive_neigh_miss_10311(NeighMissNat10311::InterfaceSnat);
}

#[test]
fn neigh_miss_static_snat_suppresses_slow_path_copy_while_parked_10311() {
    drive_neigh_miss_10311(NeighMissNat10311::StaticSnat);
}

#[test]
fn neigh_miss_nptv6_suppresses_slow_path_copy_while_parked_10311() {
    drive_neigh_miss_10311(NeighMissNat10311::Nptv6);
}
// #10525: DNAT-to-self IKE must pass the userspace fine gates (lo0 + to-zone
// junos-host) before Stage-11 reinject, and must seed the live-exchange table
// only AFTER those gates pass. The VIP 203.0.113.9:500/udp DNATs to the
// firewall's own 10.0.61.1:500; Stage 11 claims it pre-NAT because
// `owns_ipsec_local_destination` accepts a NAT external whose translations all
// target configured interface addresses and no transit DNAT matches it
// (#11439). The reinject carries the wire tuple (`NatDecision::default`, no
// translation), so both fine gates judge the external tuple.
const IKE_10525_SRC: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const IKE_10525_VIP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const IKE_10525_SPI: u64 = 0x1122_3344_5566_7788;
const IKE_10525_RESPONDER_SPI: u64 = 0x8877_6655_4433_2211;
const IKE_10525_IFINDEX: u32 = 12;

fn dnat_to_self_snapshot_10525() -> ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    snapshot.destination_nat_rules = vec![DestinationNATRuleSnapshot {
        name: "vip-to-self-ike".to_string(),
        from_zone: "wan".to_string(),
        destination_address: "203.0.113.9".to_string(),
        destination_port: 500,
        protocol: "udp".to_string(),
        pool_address: "10.0.61.1".to_string(),
        pool_port: 500,
        ..Default::default()
    }];
    snapshot
}

fn junos_host_ike_deny_10525() -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: "no-ike-to-vip".to_string(),
        from_zone: "wan".to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["203.0.113.9/32".to_string()],
        applications: vec!["ike-500".to_string()],
        application_terms: vec![crate::protocol::PolicyApplicationSnapshot {
            name: "ike-500".to_string(),
            protocol: "udp".to_string(),
            source_port: String::new(),
            destination_port: "500".to_string(),
            icmp_type: None,
            icmp_code: None,
            inactivity_timeout: None,
        }],
        action: "deny".to_string(),
        ..Default::default()
    }
}

fn lo0_ike_discard_snapshot_10525() -> ConfigSnapshot {
    let mut snapshot = dnat_to_self_snapshot_10525();
    snapshot.flow.lo0_filter_input_v4 = "protect-re".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "protect-re".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "drop-ike".to_string(),
            destination_addresses: vec!["203.0.113.9/32".to_string()],
            protocols: vec!["udp".to_string()],
            destination_ports: vec!["500".to_string()],
            action: "discard".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot
}

/// `reth0.80` (ifindex 12) is VLAN 80 on parent ifindex 11, so the tagged-only
/// ingress gate (#11297) drops untagged frames on it. Insert the 802.1Q tag
/// ahead of the existing EtherType so IPv4 and IPv6 frames keep their family.
fn tag_ike_frame_vlan80_10525(mut frame: Vec<u8>) -> Vec<u8> {
    frame.splice(12..12, [0x81, 0x00, 0x00, 0x50]);
    frame
}

/// Shim metadata for a frame tagged by `tag_ike_frame_vlan80_10525`: the VID
/// and tag-present bit `userspace-xdp` reports for a tagged frame, and offsets
/// past the 4-byte tag. Build `meta` from the tagged frame so `pkt_len`
/// already counts the tag.
fn tag_ike_meta_vlan80_10525(mut meta: UserspaceDpMeta) -> UserspaceDpMeta {
    meta.ingress_vlan_id = 80;
    meta.ingress_vlan_present = 1;
    meta.l3_offset += 4;
    meta.l4_offset += 4;
    meta.payload_offset += 4;
    meta
}

fn new_ike_frame_10525() -> Vec<u8> {
    let mut frame = build_stage11_ike_v4_frame_10516(
        IKE_10525_SRC,
        IKE_10525_VIP,
        40_000,
        500,
        IKE_10525_SPI,
        0,
    );
    frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_WAN_MAC);
    tag_ike_frame_vlan80_10525(frame)
}

fn followup_ike_frame_10525() -> Vec<u8> {
    let mut frame = build_stage11_ike_v4_frame_10516(
        IKE_10525_SRC,
        IKE_10525_VIP,
        40_000,
        500,
        IKE_10525_SPI,
        IKE_10525_RESPONDER_SPI,
    );
    frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_WAN_MAC);
    tag_ike_frame_vlan80_10525(frame)
}

fn ike_meta_10525(frame: &[u8]) -> UserspaceDpMeta {
    tag_ike_meta_vlan80_10525(stage11_ipv4_udp_meta_10516(
        frame,
        IKE_10525_SRC,
        IKE_10525_VIP,
        IKE_10525_IFINDEX,
        40_000,
        500,
    ))
}

fn ike_key_10525() -> crate::afxdp::forwarding::IkeExchangeKey {
    crate::afxdp::forwarding::IkeExchangeKey::new(
        IKE_10525_SPI,
        IpAddr::V4(IKE_10525_SRC),
        IpAddr::V4(IKE_10525_VIP),
        crate::test_zone_ids::TEST_WAN_ZONE_ID,
        0,
    )
}

fn run_stage11_ike_poll_10525(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
    ike_exchanges: &Arc<crate::afxdp::forwarding::IkeExchangeTable>,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    usize,
    Vec<bool>,
    BatchCounters,
    DebugPollCounters,
) {
    let forwarding = build_forwarding_state(snapshot);
    assert!(
        forwarding.owns_ipsec_local_destination(IpAddr::V4(IKE_10525_VIP)),
        "premise: the DNAT-to-self VIP must be XFRM-local so Stage 11 claims the IKE pre-NAT"
    );
    forwarding.ipsec_sa.publish_empty_dump_for_test();
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, meta.ingress_ifindex as i32, 0);
    binding.interface = Arc::<str>::from(match meta.ingress_ifindex {
        6 => "ge-0-0-1",
        12 => "reth0.80",
        _ => "ge-0-0-1",
    });
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let (batch, dbg) = txn_run_descriptor_inner_with_slow_path_and_ike(
        &mut binding,
        &mut sessions,
        &forwarding,
        &txn_ha_state(),
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(&reinjector),
        ike_exchanges,
    );
    (
        reinjector.status(),
        reinjector.delegated_status(),
        binding.scratch.scratch_recycle.len(),
        reinjector.test_enqueued_delegated(),
        batch,
        dbg,
    )
}

fn run_stage11_ike_poll_with_binding_10585(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
    ike_exchanges: &Arc<crate::afxdp::forwarding::IkeExchangeTable>,
    interface: &str,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    usize,
    Vec<bool>,
    BatchCounters,
    DebugPollCounters,
) {
    let forwarding = build_forwarding_state(snapshot);
    forwarding.ipsec_sa.publish_empty_dump_for_test();
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, meta.ingress_ifindex as i32, 0);
    binding.interface = Arc::<str>::from(interface);
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let (batch, dbg) = txn_run_descriptor_inner_with_slow_path_and_ike(
        &mut binding,
        &mut sessions,
        &forwarding,
        &txn_ha_state(),
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(&reinjector),
        ike_exchanges,
    );
    (
        reinjector.status(),
        reinjector.delegated_status(),
        binding.scratch.scratch_recycle.len(),
        reinjector.test_enqueued_delegated(),
        batch,
        dbg,
    )
}

fn run_stage11_ike_poll_10585(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
    ike_exchanges: &Arc<crate::afxdp::forwarding::IkeExchangeTable>,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    usize,
    Vec<bool>,
    BatchCounters,
    DebugPollCounters,
) {
    let interface = match meta.ingress_ifindex {
        12 => "reth0.80",
        24 => "reth1.0",
        _ => "ge-0-0-0",
    };
    run_stage11_ike_poll_with_binding_10585(snapshot, frame, meta, ike_exchanges, interface)
}

fn run_stage11_gre_ike_poll_10585(
    snapshot: &ConfigSnapshot,
    frame: &[u8],
    meta: UserspaceDpMeta,
    ike_exchanges: &Arc<crate::afxdp::forwarding::IkeExchangeTable>,
) -> (
    crate::slowpath::SlowPathStatus,
    crate::slowpath::SlowPathStatus,
    usize,
    Vec<bool>,
    BatchCounters,
    DebugPollCounters,
) {
    run_stage11_ike_poll_with_binding_10585(snapshot, frame, meta, ike_exchanges, "ge-0-0-0")
}

fn junos_host_ike_deny_10585(
    from_zone: &str,
    source: &str,
    destination: &str,
    application: &str,
) -> PolicyRuleSnapshot {
    let application_terms = if application == "any" {
        Vec::new()
    } else {
        vec![crate::protocol::PolicyApplicationSnapshot {
            name: application.to_string(),
            protocol: "udp".to_string(),
            source_port: String::new(),
            destination_port: application
                .strip_prefix("ike-")
                .unwrap_or("500")
                .to_string(),
            icmp_type: None,
            icmp_code: None,
            inactivity_timeout: None,
        }]
    };
    PolicyRuleSnapshot {
        name: format!("deny-{application}"),
        from_zone: from_zone.to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec![source.to_string()],
        destination_addresses: vec![destination.to_string()],
        applications: vec![application.to_string()],
        application_terms,
        action: "deny".to_string(),
        ..Default::default()
    }
}

fn build_gre_inner_ike_frame_10585(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    initiator_spi: u64,
    responder_spi: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(if dst_port == 4500 { 20 } else { 16 });
    if dst_port == 4500 {
        payload.extend_from_slice(&[0, 0, 0, 0]);
    }
    payload.extend_from_slice(&initiator_spi.to_be_bytes());
    payload.extend_from_slice(&responder_spi.to_be_bytes());
    payload.extend_from_slice(&[0; 8]);
    let mut inner = build_gre_inner_v4(PROTO_UDP, 8 + payload.len());
    inner[12..16].copy_from_slice(&src.octets());
    inner[16..20].copy_from_slice(&dst.octets());
    inner[10..12].fill(0);
    let ip_sum = checksum16(&inner[0..20]);
    inner[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    inner[20..22].copy_from_slice(&src_port.to_be_bytes());
    inner[22..24].copy_from_slice(&dst_port.to_be_bytes());
    inner[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    inner[26..28].fill(0);
    inner[28..].copy_from_slice(&payload);
    build_gre_to_self_outer_frame_with_inner(0x0800, &inner)
}

fn gre_ike_meta_10585(frame: &[u8]) -> UserspaceDpMeta {
    gre_to_self_outer_meta(0, frame.len())
}

fn build_gre_inner_ike_v6_frame_10585(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    initiator_spi: u64,
    responder_spi: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(if dst_port == 4500 { 20 } else { 16 });
    if dst_port == 4500 {
        payload.extend_from_slice(&[0, 0, 0, 0]);
    }
    payload.extend_from_slice(&initiator_spi.to_be_bytes());
    payload.extend_from_slice(&responder_spi.to_be_bytes());
    payload.extend_from_slice(&[0; 8]);
    let mut inner = vec![0x60, 0, 0, 0, 0, 0, PROTO_UDP, 64];
    inner.extend_from_slice(&src.octets());
    inner.extend_from_slice(&dst.octets());
    inner.extend_from_slice(&src_port.to_be_bytes());
    inner.extend_from_slice(&dst_port.to_be_bytes());
    inner.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    inner.extend_from_slice(&[0, 0]);
    inner.extend_from_slice(&payload);
    let inner_payload_len = (inner.len() - 40) as u16;
    inner[4..6].copy_from_slice(&inner_payload_len.to_be_bytes());
    crate::afxdp::frame::checksum::recompute_l4_checksum_ipv6(&mut inner, 40, PROTO_UDP)
        .expect("GRE-inner IPv6 UDP checksum");

    let mut gre = vec![0, 0, 0x86, 0xdd];
    gre.extend_from_slice(&inner);
    let mut frame = vec![
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, // outer destination MAC
        0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, // outer peer MAC
        0x86, 0xdd, // IPv6
        0x60, 0, 0, 0, // version and traffic class
    ];
    frame.extend_from_slice(&(gre.len() as u16).to_be_bytes());
    frame.extend_from_slice(&[PROTO_GRE, 64]);
    frame.extend_from_slice(&GRE_V6_PEER);
    frame.extend_from_slice(&GRE_V6_LOCAL);
    frame.extend_from_slice(&gre);
    frame
}

fn build_stage11_ike_v6_frame_10585(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    initiator_spi: u64,
    responder_spi: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(if dst_port == 4500 { 20 } else { 16 });
    if dst_port == 4500 {
        payload.extend_from_slice(&[0, 0, 0, 0]);
    }
    payload.extend_from_slice(&initiator_spi.to_be_bytes());
    payload.extend_from_slice(&responder_spi.to_be_bytes());
    payload.extend_from_slice(&[0; 8]);
    let mut frame = vec![
        0, 0, 0, 0, 0, 0, // destination MAC
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // peer source MAC
        0x86, 0xdd, // IPv6
        0x60, 0, 0, 0, // version and traffic class
    ];
    frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_WAN_MAC);
    frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[PROTO_UDP, 64]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]); // checksum field filled below.
    frame.extend_from_slice(&payload);
    crate::afxdp::frame::checksum::recompute_l4_checksum_ipv6(&mut frame[14..], 40, PROTO_UDP)
        .expect("IPv6 UDP checksum");
    frame
}

fn stage11_ipv6_udp_meta_10585(
    frame: &[u8],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    ingress_ifindex: u32,
    src_port: u16,
    dst_port: u16,
) -> UserspaceDpMeta {
    let mut src_addr = [0u8; 16];
    src_addr.copy_from_slice(&src.octets());
    let mut dst_addr = [0u8; 16];
    dst_addr.copy_from_slice(&dst.octets());
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex,
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 62,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        flow_src_port: src_port,
        flow_dst_port: dst_port,
        flow_src_addr: src_addr,
        flow_dst_addr: dst_addr,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

fn static_nat_to_self_snapshot_10585() -> ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    snapshot.static_nat_rules = vec![StaticNATRuleSnapshot {
        name: "ike-static-self".to_string(),
        from_zone: "wan".to_string(),
        external_ip: "203.0.113.10".to_string(),
        internal_ip: "10.0.61.1".to_string(),
        match_destination_port: 500,
        mapped_port: 500,
        ..Default::default()
    }];
    snapshot
}

fn v6_dnat_to_self_snapshot_10585() -> ConfigSnapshot {
    let mut snapshot = dnat_to_self_snapshot_10525();
    snapshot
        .destination_nat_rules
        .push(DestinationNATRuleSnapshot {
            name: "vip6-to-self-ike".to_string(),
            from_zone: "wan".to_string(),
            destination_address: "2001:db8:1058::9".to_string(),
            destination_port: 500,
            protocol: "udp".to_string(),
            pool_address: "2001:559:8585:ef00::1".to_string(),
            pool_port: 500,
            ..Default::default()
        });
    snapshot
}

#[test]
// R1 / RED-on-revert: removing the pre-reinject fine gate restores delegated
// reinject + seed; moving the seed before gates restores the table entry.
fn r1_dnat_to_self_ike_fine_deny_drops_without_seed_or_reinject_10525() {
    let mut snapshot = dnat_to_self_snapshot_10525();
    snapshot.policies.push(junos_host_ike_deny_10525());
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let frame = new_ike_frame_10525();
    let meta = ike_meta_10525(&frame);
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_ike_poll_10525(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(
        delegated.queued_packets, 0,
        "a to-zone junos-host DENY covering the DNAT-to-self IKE must drop it before \
         Stage-11 reinject (#10525 confirmed bypass)"
    );
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(
        ike_exchanges.len(),
        0,
        "a fine-denied IKE must NEVER seed the live-exchange table (#10525 seed discipline)"
    );
    assert_eq!(dbg.local, 1);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "a fine deny is a policy deny, not a host-inbound deny"
    );
}

#[test]
// R2 / RED-on-revert: removing the pre-reinject lo0 gate restores delegated
// reinject + seed; moving the seed before gates restores the table entry.
fn r2_dnat_to_self_ike_lo0_discard_drops_without_seed_10525() {
    let snapshot = lo0_ike_discard_snapshot_10525();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let frame = new_ike_frame_10525();
    let meta = ike_meta_10525(&frame);
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_ike_poll_10525(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(
        delegated.queued_packets, 0,
        "an lo0 filter-input discard covering the DNAT-to-self IKE must drop it before \
         Stage-11 reinject (#10525 skipped userspace lo0 eval)"
    );
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(
        ike_exchanges.len(),
        0,
        "an lo0-denied IKE must NEVER seed the live-exchange table (#10525 seed discipline)"
    );
    assert_eq!(dbg.local, 1);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);
}

#[test]
// R3 / RED-on-revert: established Stage-11 IKE must not bypass a late fine
// deny; removing the per-packet gate admits the seeded follow-up.
fn r3_seeded_ike_followup_late_fine_deny_drops_10525() {
    let mut snapshot = dnat_to_self_snapshot_10525();
    snapshot.policies.push(junos_host_ike_deny_10525());
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    ike_exchanges.seed(ike_key_10525(), 123_000_000_000);
    let frame = followup_ike_frame_10525();
    let meta = ike_meta_10525(&frame);
    let (trusted, delegated, recycled, queues, _batch, dbg) =
        run_stage11_ike_poll_10525(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(
        delegated.queued_packets, 0,
        "an established IKE follow-up must be re-gated per packet: a late fine deny drops \
         it (#10525 session-HIT parity)"
    );
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(dbg.local, 1);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(
        ike_exchanges.len(),
        1,
        "the drop is per-packet re-eval without teardown: the seed stays and every follow-up \
         is re-gated until it idles out"
    );
}

#[test]
// C1 / control: coarse-admitted IKE with no fine/lo0 match remains delegated,
// and the caller seeds only after the gates pass.
fn c1_dnat_to_self_ike_admits_and_seeds_delegated_10525() {
    let snapshot = dnat_to_self_snapshot_10525();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let frame = new_ike_frame_10525();
    let meta = ike_meta_10525(&frame);
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_ike_poll_10525(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(
        delegated.queued_packets, 1,
        "control: coarse-admitted IKE with no fine/lo0 deny must still delegate byte-identically"
    );
    assert_eq!(queues, vec![true]);
    assert_eq!(recycled, 1);
    assert_eq!(
        ike_exchanges.len(),
        1,
        "control: an admitted NEW IKE must seed exactly once"
    );
    assert!(
        ike_exchanges.matches(&ike_key_10525(), 123_000_000_000),
        "control: the seed must be keyed (initiator SPI, peer, local)"
    );
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(dbg.host_inbound_deny, 0);
    assert_eq!(batch.host_inbound_denied_packets, 0);
}

#[test]
// C2 / control: the existing coarse host-inbound deny remains first and never
// seeds or reinjects.
fn c2_dnat_to_self_ike_coarse_deny_drops_without_seed_10525() {
    let mut snapshot = dnat_to_self_snapshot_10525();
    for zone in snapshot.zones.iter_mut() {
        zone.host_inbound_system_services.clear();
    }
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let frame = new_ike_frame_10525();
    let meta = ike_meta_10525(&frame);
    let (trusted, delegated, recycled, queues, batch, _dbg) =
        run_stage11_ike_poll_10525(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(
        delegated.queued_packets, 0,
        "control: a zone omitting `ike` must deny (coarse gate)"
    );
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(
        ike_exchanges.len(),
        0,
        "control: a coarse-denied IKE must never seed (#6471)"
    );
    assert_eq!(batch.host_inbound_denied_packets, 1);
}

#[test]
// T1 / RED-on-revert: the shared Stage-11 fine gate must apply to an
// application-any DENY on an IKE packet after GRE decapsulation.
fn t1_gre_inner_ike_application_any_deny_drops_10585() {
    let src = Ipv4Addr::new(198, 51, 100, 10);
    let dst = Ipv4Addr::new(10, 255, 0, 1);
    let mut snapshot = gre_to_self_native_untagged_snapshot();
    snapshot.policies.push(junos_host_ike_deny_10585(
        "wan",
        "198.51.100.10/32",
        "10.255.0.1/32",
        "any",
    ));
    let frame = build_gre_inner_ike_frame_10585(src, dst, 40_000, 500, 0x1058_5001, 0);
    let meta = gre_ike_meta_10585(&frame);
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_gre_ike_poll_10585(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(ike_exchanges.len(), 0);
    assert_eq!(dbg.local, 1);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);
}

#[test]
// T2 / RED-on-revert: GRE decapsulation must preserve tunnel-zone attribution
// for the existing IKE-tuple application match as well as application-any.
fn t2_gre_inner_ike_tuple_deny_drops_10585() {
    let src = Ipv4Addr::new(198, 51, 100, 10);
    let dst = Ipv4Addr::new(10, 255, 0, 1);
    let mut snapshot = gre_to_self_native_untagged_snapshot();
    snapshot.policies.push(junos_host_ike_deny_10585(
        "wan",
        "198.51.100.10/32",
        "10.255.0.1/32",
        "ike-500",
    ));
    let frame = build_gre_inner_ike_frame_10585(src, dst, 40_000, 500, 0x1058_5002, 0);
    let meta = gre_ike_meta_10585(&frame);
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_gre_ike_poll_10585(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(ike_exchanges.len(), 0);
    assert_eq!(dbg.local, 1);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);
}

#[test]
// T3 / RED-on-revert: a seeded GRE-inner follow-up is re-evaluated per packet,
// while the pre-existing seed remains available for later traffic.
fn t3_gre_inner_seeded_followup_late_deny_drops_10585() {
    let src = Ipv4Addr::new(198, 51, 100, 10);
    let dst = Ipv4Addr::new(10, 255, 0, 1);
    let mut snapshot = gre_to_self_native_untagged_snapshot();
    snapshot.policies.push(junos_host_ike_deny_10585(
        "wan",
        "198.51.100.10/32",
        "10.255.0.1/32",
        "any",
    ));
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let key = crate::afxdp::forwarding::IkeExchangeKey::new(
        0x1058_5003,
        IpAddr::V4(src),
        IpAddr::V4(dst),
        crate::test_zone_ids::TEST_WAN_ZONE_ID,
        0,
    );
    ike_exchanges.seed(key.clone(), 123_000_000_000);
    let frame = build_gre_inner_ike_frame_10585(src, dst, 40_000, 500, 0x1058_5003, 0xaabb_ccdd);
    let meta = gre_ike_meta_10585(&frame);
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_gre_ike_poll_10585(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(ike_exchanges.len(), 1);
    assert!(ike_exchanges.matches(&key, 123_000_000_000));
    assert_eq!(dbg.local, 1);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);
}

#[test]
// T4 / control: the same GRE-inner positive IKE remains delegated and seeded
// when no fine policy or lo0 rule matches.
fn t4_gre_inner_ike_control_delegates_and_seeds_10585() {
    let src = Ipv4Addr::new(198, 51, 100, 10);
    let dst = Ipv4Addr::new(10, 255, 0, 1);
    let snapshot = gre_to_self_native_untagged_snapshot();
    let frame = build_gre_inner_ike_frame_10585(src, dst, 40_000, 500, 0x1058_5004, 0);
    let meta = gre_ike_meta_10585(&frame);
    let key = crate::afxdp::forwarding::IkeExchangeKey::new(
        0x1058_5004,
        IpAddr::V4(src),
        IpAddr::V4(dst),
        crate::test_zone_ids::TEST_WAN_ZONE_ID,
        0,
    );
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_gre_ike_poll_10585(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 1);
    assert_eq!(queues, vec![true]);
    assert_eq!(recycled, 1);
    assert_eq!(ike_exchanges.len(), 1);
    assert!(ike_exchanges.matches(&key, 123_000_000_000));
    assert_eq!(dbg.local, 0, "control local counter must stay zero");
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(batch.host_inbound_denied_packets, 0);
}

#[test]
// T5 / RED-on-revert: static-NAT external addresses must take the same
// fine-gated Stage-11 path as DNAT external addresses.
fn t5_static_nat_to_self_ike_application_any_deny_drops_10585() {
    let src = Ipv4Addr::new(198, 51, 100, 10);
    let dst = Ipv4Addr::new(203, 0, 113, 10);
    let mut snapshot = static_nat_to_self_snapshot_10585();
    snapshot.policies.push(junos_host_ike_deny_10585(
        "wan",
        "198.51.100.10/32",
        "203.0.113.10/32",
        "any",
    ));
    let mut frame = build_stage11_ike_v4_frame_10516(src, dst, 40_000, 500, 0x1058_5005, 0);
    frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_WAN_MAC);
    let frame = tag_ike_frame_vlan80_10525(frame);
    let meta = tag_ike_meta_vlan80_10525(stage11_ipv4_udp_meta_10516(
        &frame, src, dst, 12, 40_000, 500,
    ));
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_ike_poll_10585(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(ike_exchanges.len(), 0);
    assert_eq!(
        dbg.local, 1,
        "static-NAT fine deny counters: local={} policy={} host={}",
        dbg.local, dbg.policy_deny, dbg.host_inbound_deny
    );
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);
}

#[test]
// T6 / RED-on-revert: the existing DNAT pin must also cover application-any,
// not only the narrower ike-500 application.
fn t6_dnat_to_self_ike_application_any_deny_drops_10585() {
    let mut snapshot = dnat_to_self_snapshot_10525();
    snapshot.policies.push(junos_host_ike_deny_10585(
        "wan",
        "198.51.100.10/32",
        "203.0.113.9/32",
        "any",
    ));
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let frame = new_ike_frame_10525();
    let meta = ike_meta_10525(&frame);
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_ike_poll_10585(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(ike_exchanges.len(), 0);
    assert_eq!(dbg.local, 1);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);
}

#[test]
// T7 / RED-on-revert: NAT-T IKE uses the same fine gate on both DNAT and
// GRE-inner ingress; a non-ESP-marker UDP/4500 packet remains SA-gated data.
fn t7_natt_4500_dnat_gre_and_esp_controls_10585() {
    let src = Ipv4Addr::new(198, 51, 100, 10);
    let gre_dst = Ipv4Addr::new(10, 255, 0, 1);
    let mut dnat_deny = dnat_to_self_snapshot_10525();
    dnat_deny.policies.push(junos_host_ike_deny_10585(
        "wan",
        "198.51.100.10/32",
        "203.0.113.9/32",
        "any",
    ));
    for rule in dnat_deny.destination_nat_rules.iter_mut() {
        rule.destination_port = 4500;
        rule.pool_port = 4500;
    }
    let mut dnat_frame =
        build_stage11_ike_v4_frame_10516(src, IKE_10525_VIP, 40_000, 4500, 0x1058_5007, 0);
    dnat_frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_WAN_MAC);
    let dnat_frame = tag_ike_frame_vlan80_10525(dnat_frame);
    let dnat_meta = tag_ike_meta_vlan80_10525(stage11_ipv4_udp_meta_10516(
        &dnat_frame,
        src,
        IKE_10525_VIP,
        12,
        40_000,
        4500,
    ));
    let dnat_ike = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_ike_poll_10585(&dnat_deny, &dnat_frame, dnat_meta, &dnat_ike);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(dnat_ike.len(), 0);
    assert_eq!(
        dbg.policy_deny, 1,
        "NAT-T DNAT fine deny counters: local={} policy={} host={}",
        dbg.local, dbg.policy_deny, dbg.host_inbound_deny
    );
    assert_eq!(dbg.local, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);

    let mut gre_deny = gre_to_self_native_untagged_snapshot();
    gre_deny.policies.push(junos_host_ike_deny_10585(
        "wan",
        "198.51.100.10/32",
        "10.255.0.1/32",
        "any",
    ));
    let gre_frame = build_gre_inner_ike_frame_10585(src, gre_dst, 40_000, 4500, 0x1058_5008, 0);
    let gre_meta = gre_ike_meta_10585(&gre_frame);
    let gre_ike = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_gre_ike_poll_10585(&gre_deny, &gre_frame, gre_meta, &gre_ike);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(gre_ike.len(), 0);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(dbg.local, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);

    let gre_control = gre_to_self_native_untagged_snapshot();
    let gre_control_frame =
        build_gre_inner_ike_frame_10585(src, gre_dst, 40_000, 4500, 0x1058_5009, 0);
    let gre_control_meta = gre_ike_meta_10585(&gre_control_frame);
    let gre_control_ike = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) = run_stage11_gre_ike_poll_10585(
        &gre_control,
        &gre_control_frame,
        gre_control_meta,
        &gre_control_ike,
    );
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 1);
    assert_eq!(queues, vec![true]);
    assert_eq!(recycled, 1);
    assert_eq!(gre_control_ike.len(), 1);
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(dbg.local, 0);
    assert_eq!(batch.host_inbound_denied_packets, 0);

    let esp_frame = build_stage11_esp_udp_frame_10516(0x0102_0304);
    let esp_meta = stage11_esp_udp_meta_10516(&esp_frame);
    let mut esp_snapshot = dnat_to_self_snapshot_10525();
    esp_snapshot.policies.push(junos_host_ike_deny_10585(
        "lan",
        "10.0.61.102/32",
        "10.0.61.1/32",
        "any",
    ));
    let esp_ike = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_ike_poll_10585(&esp_snapshot, &esp_frame, esp_meta, &esp_ike);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(esp_ike.len(), 0);
    assert_eq!(
        dbg.local, 0,
        "ESP-in-UDP with no loaded SA must drop at the SA gate, before the fine gates"
    );
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(batch.host_inbound_denied_packets, 0);
    let (_, delegated, sa_counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_on_snapshot_with_options_10516(
            &esp_snapshot,
            &esp_frame,
            esp_meta,
            None,
            false,
            false,
        );
    assert_eq!(delegated.queued_packets, 0);
    assert_eq!(queues, Vec::<bool>::new());
    assert_eq!(recycled, 1);
    assert_eq!(sa_counters.sa_miss_dropped_packets, 1);
}

#[test]
// T8 / RED-on-revert: the v6 DNAT-to-self path must use the same fine policy
// evaluation and same-family host-bound destination as v4.
fn t8_v6_dnat_to_self_ike_application_any_deny_drops_10585() {
    let src = "2001:db8:1058::10".parse::<Ipv6Addr>().unwrap();
    let dst = "2001:db8:1058::9".parse::<Ipv6Addr>().unwrap();
    let mut snapshot = v6_dnat_to_self_snapshot_10585();
    snapshot.policies.push(junos_host_ike_deny_10585(
        "wan",
        "2001:db8:1058::10/128",
        "2001:db8:1058::9/128",
        "any",
    ));
    let frame = build_stage11_ike_v6_frame_10585(src, dst, 40_000, 500, 0x1058_500a, 0);
    let frame = tag_ike_frame_vlan80_10525(frame);
    let meta = tag_ike_meta_vlan80_10525(stage11_ipv6_udp_meta_10585(
        &frame, src, dst, 12, 40_000, 500,
    ));
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_ike_poll_10585(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(ike_exchanges.len(), 0);
    assert_eq!(dbg.local, 1);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);
    let mut gre_snapshot = gre_to_self_snapshot_v6();
    let gre_src = "2001:db8:1058::10".parse::<Ipv6Addr>().unwrap();
    let gre_dst = "2001:db8:1058::1".parse::<Ipv6Addr>().unwrap();
    for interface in gre_snapshot.interfaces.iter_mut() {
        if interface.ifindex == 77 {
            interface.addresses.push(InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8:1058::1/128".to_string(),
                scope: 0,
                ..Default::default()
            });
        }
        if interface.ifindex == 11 && interface.parent_ifindex == 0 {
            // The outer frame is untagged (VID 0): select native VLAN 80 on
            // the underlay, as `gre_to_self_native_untagged_snapshot` does.
            interface.native_vlan_id = 80;
        }
    }
    gre_snapshot.policies.push(junos_host_ike_deny_10585(
        "wan",
        "2001:db8:1058::10/128",
        "2001:db8:1058::1/128",
        "any",
    ));
    let gre_frame =
        build_gre_inner_ike_v6_frame_10585(gre_src, gre_dst, 40_000, 500, 0x1058_500c, 0);
    let gre_meta = gre_to_self_outer_meta_v6(0, gre_frame.len());
    let gre_ike = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_gre_ike_poll_10585(&gre_snapshot, &gre_frame, gre_meta, &gre_ike);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(gre_ike.len(), 0);
    assert_eq!(dbg.local, 1);
    assert_eq!(dbg.policy_deny, 1);
    assert_eq!(batch.host_inbound_denied_packets, 0);
}

#[test]
// T9 / control: GRE-inner coarse denial remains first and is not re-admitted
// by the fine policy path.
fn t9_gre_inner_coarse_deny_remains_first_10585() {
    let src = Ipv4Addr::new(198, 51, 100, 10);
    let dst = Ipv4Addr::new(10, 255, 0, 1);
    let mut snapshot = gre_to_self_native_untagged_snapshot();
    for zone in snapshot.zones.iter_mut() {
        zone.host_inbound_system_services.clear();
        if zone.name == "wan" {
            // #11054: admit the outer GRE while leaving inner IKE denied, so
            // this test reaches the GRE-inner coarse-deny path it specifies.
            zone.host_inbound_configured = true;
            zone.host_inbound_system_services.push("gre".to_string());
        }
    }
    let frame = build_gre_inner_ike_frame_10585(src, dst, 40_000, 500, 0x1058_500b, 0);
    let meta = gre_ike_meta_10585(&frame);
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let (trusted, delegated, recycled, queues, batch, dbg) =
        run_stage11_gre_ike_poll_10585(&snapshot, &frame, meta, &ike_exchanges);
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 0);
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(ike_exchanges.len(), 0);
    assert_eq!(dbg.policy_deny, 0);
    assert_eq!(dbg.local, 0);
    assert_eq!(batch.host_inbound_denied_packets, 1);
}

// #14125: SA-checked ESP-in-UDP must pay the same fine lo0 / to-zone
// junos-host gates as positive IKE before delegated reinject. Raw ESP/AH
// is hard-dropped earlier and never reaches these gates; these cells use
// a loaded SA so the packet WOULD delegate without the fix.
fn esp_in_udp_snapshot_14125() -> ConfigSnapshot {
    nat_snapshot()
}

fn esp_in_udp_sa_key_14125(spi: u32) -> crate::afxdp::forwarding::IpsecSaKey {
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1));
    crate::afxdp::forwarding::ipsec_sa_key(dst, spi, src).expect("same-family SA fixture")
}

fn esp_in_udp_junos_host_deny_14125() -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: "no-esp-to-host".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec!["10.0.61.102/32".to_string()],
        destination_addresses: vec!["10.0.61.1/32".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "deny".to_string(),
        ..Default::default()
    }
}

fn esp_in_udp_lo0_discard_snapshot_14125() -> ConfigSnapshot {
    let mut snapshot = esp_in_udp_snapshot_14125();
    snapshot.flow.lo0_filter_input_v4 = "protect-re".to_string();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "protect-re".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "drop-esp-in-udp".to_string(),
            destination_addresses: vec!["10.0.61.1/32".to_string()],
            protocols: vec!["udp".to_string()],
            destination_ports: vec!["4500".to_string()],
            action: "discard".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot
}

#[test]
// RED-on-revert: without the #14125 gate extension the SA-hit packet
// delegates (queued_packets == 1) instead of dropping at junos-host.
fn stage11_esp_in_udp_sa_hit_junos_host_deny_drops_14125() {
    let spi = 0x1412_5001;
    let mut snapshot = esp_in_udp_snapshot_14125();
    snapshot.policies.push(esp_in_udp_junos_host_deny_14125());
    let frame = build_stage11_esp_udp_frame_10516(spi);
    let meta = stage11_esp_udp_meta_10516(&frame);
    let (trusted, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_on_snapshot_with_options_10516(
            &snapshot,
            &frame,
            meta,
            Some(esp_in_udp_sa_key_14125(spi)),
            false,
            false,
        );
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(
        delegated.queued_packets, 0,
        "a to-zone junos-host DENY covering SA-checked ESP-in-UDP must drop it before \
         Stage-11 reinject (#14125 confirmed bypass)"
    );
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(counters.sa_miss_dropped_packets, 0);
}

#[test]
// RED-on-revert: without the #14125 gate extension the SA-hit packet
// delegates instead of dropping at the lo0 filter.
fn stage11_esp_in_udp_sa_hit_lo0_discard_drops_14125() {
    let spi = 0x1412_5002;
    let snapshot = esp_in_udp_lo0_discard_snapshot_14125();
    let frame = build_stage11_esp_udp_frame_10516(spi);
    let meta = stage11_esp_udp_meta_10516(&frame);
    let (trusted, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_on_snapshot_with_options_10516(
            &snapshot,
            &frame,
            meta,
            Some(esp_in_udp_sa_key_14125(spi)),
            false,
            false,
        );
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(
        delegated.queued_packets, 0,
        "an lo0 filter-input discard covering SA-checked ESP-in-UDP must drop it before \
         Stage-11 reinject (#14125 skipped userspace lo0 eval)"
    );
    assert!(queues.is_empty());
    assert_eq!(recycled, 1);
    assert_eq!(counters.sa_miss_dropped_packets, 0);
}

#[test]
// Control: SA-checked ESP-in-UDP with no fine/lo0 match still delegates
// byte-identically (the fix must not break the data plane).
fn stage11_esp_in_udp_sa_hit_no_fine_match_delegates_14125() {
    let spi = 0x1412_5003;
    let snapshot = esp_in_udp_snapshot_14125();
    let frame = build_stage11_esp_udp_frame_10516(spi);
    let meta = stage11_esp_udp_meta_10516(&frame);
    let (trusted, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_on_snapshot_with_options_10516(
            &snapshot,
            &frame,
            meta,
            Some(esp_in_udp_sa_key_14125(spi)),
            false,
            false,
        );
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(
        delegated.queued_packets, 1,
        "control: SA-checked ESP-in-UDP with no fine/lo0 deny must still delegate"
    );
    assert_eq!(queues, vec![true]);
    assert_eq!(recycled, 1);
    assert_eq!(counters.sa_miss_dropped_packets, 0);
}

#[test]
// Control: a fine deny written for a DIFFERENT source must not drop this
// SA's ESP-in-UDP (no over-matching from widening the gate).
fn stage11_esp_in_udp_sa_hit_other_source_deny_still_delegates_14125() {
    let spi = 0x1412_5004;
    let mut snapshot = esp_in_udp_snapshot_14125();
    let mut deny = esp_in_udp_junos_host_deny_14125();
    deny.source_addresses = vec!["10.0.61.200/32".to_string()];
    snapshot.policies.push(deny);
    let frame = build_stage11_esp_udp_frame_10516(spi);
    let meta = stage11_esp_udp_meta_10516(&frame);
    let (trusted, delegated, counters, recycled, queues, _forwarded) =
        run_stage11_frame_poll_on_snapshot_with_options_10516(
            &snapshot,
            &frame,
            meta,
            Some(esp_in_udp_sa_key_14125(spi)),
            false,
            false,
        );
    assert_eq!(trusted.queued_packets, 0);
    assert_eq!(delegated.queued_packets, 1);
    assert_eq!(queues, vec![true]);
    assert_eq!(recycled, 1);
    assert_eq!(counters.sa_miss_dropped_packets, 0);
}

/// Build a canonical LAN -> xfrmi (`secure_tunnel == true`, `ARPHRD_NONE`)
/// snapshot for #19213 descriptor-level tests. When `vrf` is `Some(name)`,
/// both the LAN ingress interface and the xfrmi egress interface live in that
/// routing instance and the tunnel destination route is installed in
/// `<name>.inet.0` (so `install_table_domain != 0`).
fn xfrmi_outbound_snapshot_19213(
    secure_tunnel: bool,
    vrf: Option<&str>,
    with_snat: bool,
    policy_action: &str,
) -> ConfigSnapshot {
    const XFRMI_IFINDEX: i32 = 42;
    let mut snapshot = nat_snapshot();
    snapshot.default_policy = "deny".to_string();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "lan-to-vpn".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: policy_action.to_string(),
        ..Default::default()
    }];
    snapshot.source_nat_rules = if with_snat {
        vec![SourceNATRuleSnapshot {
            name: "lan-to-vpn-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.61.0/24".to_string()],
            interface_mode: true,
            ..Default::default()
        }]
    } else {
        Vec::new()
    };
    let ri = vrf.unwrap_or("").to_string();
    let ri_domain = vrf
        .map(|name| crate::session::install_table_identity(name).0)
        .unwrap_or(0);
    let table = match vrf {
        Some(name) => format!("{name}.inet.0"),
        None => "inet.0".to_string(),
    };
    if let Some(lan) = snapshot.interfaces.iter_mut().find(|i| i.ifindex == 24) {
        lan.routing_instance = ri.clone();
        lan.routing_domain = ri_domain;
    }
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "st0.0".to_string(),
        zone: "wan".to_string(),
        egress_zone: "wan".to_string(),
        routing_instance: ri,
        routing_domain: ri_domain,
        linux_name: "xfrm0".to_string(),
        ifindex: XFRMI_IFINDEX,
        redundancy_group: 1,
        mtu: 1400,
        tunnel: true,
        secure_tunnel,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.5.5.1/30".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.routes.push(RouteSnapshot {
        table,
        family: "inet".to_string(),
        destination: "192.168.99.0/24".to_string(),
        next_hops: vec!["10.5.5.2".to_string()],
        preference: 5,
        ..Default::default()
    });
    v5(snapshot)
}

fn xfrmi_gre_decap_snapshot_19213(secure_tunnel: bool, vrf: Option<&str>) -> ConfigSnapshot {
    const XFRMI_IFINDEX: i32 = 42;
    let mut snapshot = gre_to_self_snapshot();
    snapshot.default_policy = "deny".to_string();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "gre-lan-to-vpn".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    }];
    let ri = vrf.unwrap_or("").to_string();
    let ri_domain = vrf
        .map(|name| crate::session::install_table_identity(name).0)
        .unwrap_or(0);
    let table = match vrf {
        Some(name) => format!("{name}.inet.0"),
        None => "inet.0".to_string(),
    };
    snapshot.tunnel_endpoints[0].zone = "lan".to_string();
    if let Some(gre) = snapshot.interfaces.iter_mut().find(|i| i.ifindex == 77) {
        gre.zone = "lan".to_string();
        gre.egress_zone = "lan".to_string();
        gre.routing_instance = ri.clone();
        gre.routing_domain = ri_domain;
    }
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "st0.0".to_string(),
        zone: "wan".to_string(),
        egress_zone: "wan".to_string(),
        routing_instance: ri,
        routing_domain: ri_domain,
        linux_name: "xfrm0".to_string(),
        ifindex: XFRMI_IFINDEX,
        redundancy_group: 1,
        mtu: 1400,
        tunnel: true,
        secure_tunnel,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.5.5.1/30".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.routes.push(RouteSnapshot {
        table,
        family: "inet".to_string(),
        destination: "192.168.99.0/24".to_string(),
        next_hops: vec!["10.5.5.2".to_string()],
        preference: 5,
        ..Default::default()
    });
    v5(snapshot)
}

/// #19213: native LAN -> route-based IPsec xfrmi (MAIN table, unstamped) must
/// bypass BOTH Barrier 1 (#10311 `pending_neigh` buffering/suppression) and
/// Barrier 2 (#11326 `slow_path_route_identity_requires_drop`), delivering
/// exactly one `Adjudicated` (q0) TUN enqueue per packet — on BOTH the initial
/// miss (with SNAT applied and session seeded) AND subsequent established hits
/// (reusing the seeded session, advancing session/zone/NAT accounting, and
/// honoring `tcp_rst_invalidate_session` on an owner TCP RST).
#[test]
fn lladdrless_xfrmi_native_lan_reinjects_adjudicated_q0_19213() {
    use crate::slowpath::SlowPathReinjector;

    let mut snapshot = xfrmi_outbound_snapshot_19213(true, None, true, "permit");
    snapshot.flow.tcp_rst_invalidate_session = true;
    let forwarding = build_forwarding_state(&snapshot);
    assert!(
        forwarding.lladdrless_egress.contains(&42),
        "secure_tunnel xfrmi must be recorded in ForwardingState.lladdrless_egress"
    );
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("ge-0-0-1");
    let mut sessions = SessionTable::new();
    let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
    reinjector.enable_test_packet_capture();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let src_ip = Ipv4Addr::new(10, 0, 61, 102);
    let dst_ip = Ipv4Addr::new(192, 168, 99, 10);
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        src_port: 40_001,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    // Packet 1: TCP SYN (session miss -> seeds session + applies SNAT + Adjudicated q0).
    let syn_frame = build_txn_tcp_syn_frame_v4(
        src_ip,
        dst_ip,
        40_001,
        443,
        crate::tcp_flags::TCP_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn_frame.len() as u16);
    let (batch1, _dbg1) = txn_run_descriptor_with_reinjector_and_exceptions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &syn_frame,
        syn_meta,
        &reinjector,
        &exceptions,
    );

    assert_eq!(batch1.validated_packets, 1);
    assert_eq!(batch1.neighbor_miss_packets, 1);
    assert_eq!(batch1.session_creates, 1);
    assert_eq!(batch1.session_hits, 0);
    assert_eq!(
        batch1.snat_packets, 1,
        "#19213: SNAT packet counter must charge admitted lladdrless xfrmi miss"
    );
    assert!(
        binding.pending_neigh.is_empty(),
        "#19213: lladdrless xfrmi must not park frames in pending_neigh"
    );
    assert_eq!(
        binding.live.slow_path_drops.load(Ordering::Relaxed),
        0,
        "#19213: lladdrless xfrmi MAIN egress must not drop at slow_path boundary"
    );
    assert!(
        !exceptions
            .lock()
            .expect("exceptions")
            .iter()
            .any(|e| e.reason() == "slow_path_ingress_identity_lost"),
        "#19213: no slow_path_ingress_identity_lost exception on MAIN xfrmi"
    );
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(
        reinjector.adjudicated_status().queued_packets,
        1,
        "#19213: native LAN->xfrmi must deliver one Adjudicated (q0) TUN enqueue"
    );
    assert_eq!(
        reinjector.test_enqueued_delegated(),
        vec![false],
        "#19213: enqueue must select Adjudicated q0 (false), not Delegated q1 (true)"
    );
    assert_eq!(binding.scratch.scratch_recycle.len(), 1);
    let captured1 = reinjector.test_enqueued_packets();
    assert_eq!(captured1.len(), 1);
    assert_eq!(
        &captured1[0].1[12..16],
        &[10, 5, 5, 1],
        "#19213: reinjected L3 packet must carry the composed interface SNAT source"
    );
    let counters1 = sessions
        .session_counters(&fwd_key)
        .expect("seeded xfrmi session must exist");
    assert_eq!(counters1.fwd_packets, 1);
    assert_eq!(counters1.fwd_bytes, syn_frame.len() as u64);
    assert_eq!(sessions.last_seen_ns(&fwd_key), Some(123_000_000_000));
    assert_eq!(
        sessions.observed_close_fields(&fwd_key).map(|(f, _)| f),
        Some(crate::tcp_flags::TCP_SYN)
    );

    // Packet 2: same 5-tuple TCP ACK (session hit -> reuses committed session,
    // no duplicate session_creates, advances counters, recycles UMEM frame once).
    binding.scratch.scratch_recycle.clear();
    let ack_frame = build_txn_tcp_syn_frame_v4(
        src_ip,
        dst_ip,
        40_001,
        443,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ack_meta = txn_meta_v4(24, crate::tcp_flags::TCP_ACK, ack_frame.len() as u16);
    let (batch2, _dbg2) = txn_run_descriptor_with_reinjector_and_exceptions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack_frame,
        ack_meta,
        &reinjector,
        &exceptions,
    );

    assert_eq!(batch2.validated_packets, 1);
    assert_eq!(batch2.neighbor_miss_packets, 1);
    assert_eq!(
        batch2.session_hits, 1,
        "#19213: second packet must hit the seeded xfrmi session"
    );
    assert_eq!(
        batch2.session_creates, 0,
        "#19213: established xfrmi hit must not re-seed the session"
    );
    assert_eq!(
        batch2.snat_packets, 1,
        "#19213: SNAT packet counter must charge established lladdrless xfrmi hit"
    );
    assert_eq!(
        binding.scratch.scratch_recycle.len(),
        1,
        "#19213: established xfrmi hit must recycle its UMEM frame exactly once"
    );
    assert!(binding.pending_neigh.is_empty());
    assert_eq!(binding.live.slow_path_drops.load(Ordering::Relaxed), 0);
    assert!(
        !exceptions
            .lock()
            .expect("exceptions")
            .iter()
            .any(|e| e.reason() == "slow_path_ingress_identity_lost")
    );
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 2);
    assert_eq!(reinjector.test_enqueued_delegated(), vec![false, false]);
    let captured2 = reinjector.test_enqueued_packets();
    assert_eq!(captured2.len(), 2);
    assert_eq!(
        &captured2[1].1[12..16],
        &[10, 5, 5, 1],
        "#19213: established xfrmi hit must preserve the session's SNAT source"
    );
    let counters2 = sessions
        .session_counters(&fwd_key)
        .expect("established xfrmi session must still exist");
    assert_eq!(
        counters2.fwd_packets, 2,
        "#19213: session fwd_packets must advance on admitted xfrmi hit"
    );
    assert_eq!(
        counters2.fwd_bytes,
        (syn_frame.len() + ack_frame.len()) as u64
    );
    assert_eq!(
        sessions.observed_close_fields(&fwd_key).map(|(f, _)| f),
        Some(crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK)
    );

    // Packet 3: owner TCP RST with `tcp_rst_invalidate_session = true` must
    // schedule RST teardown in `scratch_rst_teardowns` while still reinjecting
    // the RST onto Adjudicated q0 and recycling the UMEM frame once.
    binding.scratch.scratch_recycle.clear();
    binding.scratch.scratch_rst_teardowns.clear();
    let rst_frame = build_txn_tcp_syn_frame_v4(
        src_ip,
        dst_ip,
        40_001,
        443,
        crate::tcp_flags::TCP_RST,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let rst_meta = txn_meta_v4(24, crate::tcp_flags::TCP_RST, rst_frame.len() as u16);
    let (batch3, _dbg3) = txn_run_descriptor_with_reinjector_and_exceptions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &rst_frame,
        rst_meta,
        &reinjector,
        &exceptions,
    );
    assert_eq!(batch3.session_hits, 1);
    assert_eq!(
        binding.scratch.scratch_rst_teardowns.len(),
        1,
        "#19213: owner TCP RST on lladdrless xfrmi must schedule rst-invalidate-session teardown"
    );
    assert_eq!(binding.scratch.scratch_rst_teardowns[0].0, fwd_key);
    assert_eq!(binding.scratch.scratch_recycle.len(), 1);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 3);
    assert_eq!(
        reinjector.test_enqueued_delegated(),
        vec![false, false, false]
    );
}

/// #19213: GRE-decapped (`owned_packet_frame.is_some()`) -> route-based IPsec
/// xfrmi (MAIN table, unstamped) must bypass Barrier 2 (#11326) without
/// incrementing `pending_neigh_decap_drops`, delivering one `Adjudicated` (q0)
/// TUN enqueue carrying the decapped inner L3 packet.
#[test]
fn lladdrless_xfrmi_gre_decap_reinjects_adjudicated_q0_19213() {
    use crate::slowpath::SlowPathReinjector;

    let snapshot = xfrmi_gre_decap_snapshot_19213(true, None);
    let forwarding = build_forwarding_state(&snapshot);
    assert!(forwarding.lladdrless_egress.contains(&42));
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
    reinjector.enable_test_packet_capture();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let inner = build_gre_inner_tcp_syn_packet_v4(Ipv4Addr::new(192, 168, 99, 20));
    let outer = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, outer.len());

    let (batch, _dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &outer,
        meta,
        &reinjector,
        &exceptions,
    );

    assert_eq!(batch.validated_packets, 1);
    assert_eq!(batch.neighbor_miss_packets, 1);
    assert_eq!(binding.scratch.scratch_recycle.len(), 1);
    assert!(binding.pending_neigh.is_empty());
    assert_eq!(
        binding
            .live
            .pending_neigh_decap_drops
            .load(Ordering::Relaxed),
        0,
        "#19213: GRE-decap -> lladdrless xfrmi is reinjected, not decap-dropped"
    );
    assert_eq!(binding.live.slow_path_drops.load(Ordering::Relaxed), 0);
    assert!(
        !exceptions
            .lock()
            .expect("exceptions")
            .iter()
            .any(|e| e.reason() == "slow_path_ingress_identity_lost")
    );
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 1);
    assert_eq!(reinjector.test_enqueued_delegated(), vec![false]);
    let captured = reinjector.test_enqueued_packets();
    assert_eq!(captured.len(), 1);
    assert_eq!(
        &captured[0].1[16..20],
        &[192, 168, 99, 20],
        "#19213: Adjudicated q0 enqueue must carry the decapped inner IPv4 dst"
    );
}

/// #19213 / #11326: VRF-stamped (`install_table_domain != 0`) traffic to an
/// xfrmi must NEVER be buffered in `pending_neigh`, must NOT seed a session or
/// allocate SNAT, and must STILL be refused fail-closed at
/// `slow_path_route_identity_requires_drop` with
/// `slow_path_ingress_identity_lost` because the generic MAIN-table `xpf-usp1`
/// TUN cannot preserve VRF/FBF routing-table identity.
#[test]
fn lladdrless_xfrmi_vrf_stamped_drops_ingress_identity_lost_19213() {
    use crate::slowpath::SlowPathReinjector;

    // Case A: native LAN RX in VRF -> xfrmi in same VRF (with SNAT configured
    // to prove zero session seeding and zero SNAT leak on VRF fail-closed drop).
    {
        let snapshot = xfrmi_outbound_snapshot_19213(true, Some("vrf-blue"), true, "permit");
        let forwarding = build_forwarding_state(&snapshot);
        assert!(forwarding.lladdrless_egress.contains(&42));
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let syn_frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(192, 168, 99, 30),
            40_002,
            443,
            crate::tcp_flags::TCP_SYN,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let syn_meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn_frame.len() as u16);
        let (batch, _dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &syn_frame,
            syn_meta,
            &reinjector,
            &exceptions,
        );

        assert_eq!(batch.validated_packets, 1);
        assert_eq!(batch.neighbor_miss_packets, 1);
        assert_eq!(
            batch.session_creates, 0,
            "#19213: VRF xfrmi fail-closed drop must not seed a session"
        );
        assert_eq!(
            sessions.len(),
            0,
            "#19213: VRF xfrmi fail-closed drop must leave session table empty"
        );
        assert_eq!(batch.snat_packets, 0);
        assert_eq!(binding.scratch.scratch_recycle.len(), 1);
        assert!(
            binding.pending_neigh.is_empty(),
            "#19213: VRF xfrmi must not park in pending_neigh"
        );
        assert_eq!(
            binding.live.slow_path_drops.load(Ordering::Relaxed),
            1,
            "#11326: VRF-stamped xfrmi must drop at slow_path identity boundary"
        );
        assert_eq!(reinjector.status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert!(reinjector.test_enqueued_delegated().is_empty());
        assert_eq!(
            exceptions
                .lock()
                .expect("exceptions")
                .back()
                .expect("slow-path exception")
                .reason(),
            "slow_path_ingress_identity_lost"
        );
    }

    // Case B: GRE-decapped in VRF -> xfrmi in same VRF.
    {
        let snapshot = xfrmi_gre_decap_snapshot_19213(true, Some("vrf-blue"));
        let forwarding = build_forwarding_state(&snapshot);
        assert!(forwarding.lladdrless_egress.contains(&42));
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let inner = build_gre_inner_tcp_syn_packet_v4(Ipv4Addr::new(192, 168, 99, 31));
        let outer = build_gre_to_self_outer_frame_v4(80, &inner);
        let meta = gre_to_self_outer_meta(80, outer.len());
        let (batch, _dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &outer,
            meta,
            &reinjector,
            &exceptions,
        );

        assert_eq!(batch.validated_packets, 1);
        assert_eq!(batch.neighbor_miss_packets, 1);
        assert_eq!(batch.session_creates, 0);
        assert_eq!(sessions.len(), 0);
        assert_eq!(binding.scratch.scratch_recycle.len(), 1);
        assert!(binding.pending_neigh.is_empty());
        assert_eq!(
            binding
                .live
                .pending_neigh_decap_drops
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(binding.live.slow_path_drops.load(Ordering::Relaxed), 1);
        assert_eq!(reinjector.status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert!(reinjector.test_enqueued_delegated().is_empty());
        assert_eq!(
            exceptions
                .lock()
                .expect("exceptions")
                .back()
                .expect("slow-path exception")
                .reason(),
            "slow_path_ingress_identity_lost"
        );
    }
}

/// #19213: zone security policy DENY still precedes lladdrless xfrmi reinject.
#[test]
fn lladdrless_xfrmi_policy_deny_drops_without_reinject_19213() {
    use crate::slowpath::SlowPathReinjector;

    let snapshot = xfrmi_outbound_snapshot_19213(true, None, false, "deny");
    let forwarding = build_forwarding_state(&snapshot);
    assert!(forwarding.lladdrless_egress.contains(&42));
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("ge-0-0-1");
    let mut sessions = SessionTable::new();
    let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let syn_frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(192, 168, 99, 40),
        40_003,
        443,
        crate::tcp_flags::TCP_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn_frame.len() as u16);
    let (batch, _dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &syn_frame,
        syn_meta,
        &reinjector,
        &exceptions,
    );

    assert_eq!(batch.validated_packets, 1);
    assert_eq!(batch.policy_denied_packets, 1);
    assert_eq!(sessions.len(), 0);
    assert_eq!(binding.scratch.scratch_recycle.len(), 1);
    assert!(binding.pending_neigh.is_empty());
    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert!(reinjector.test_enqueued_delegated().is_empty());
}

/// #19213 positive control: an ordinary egress interface NOT in
/// `lladdrless_egress` (`secure_tunnel == false`) STILL hits #10311
/// `pending_neigh` buffering for native LAN RX and #11326
/// `slow_path_ingress_identity_lost` drop for GRE-decapped packets.
#[test]
fn ordinary_ethernet_missing_neigh_retains_10311_and_11326_controls_19213() {
    use crate::slowpath::SlowPathReinjector;

    // Control 1: native LAN RX -> non-lladdrless egress parks in pending_neigh
    // and suppresses slow-path reinject (#10311).
    {
        let snapshot = xfrmi_outbound_snapshot_19213(false, None, false, "permit");
        let forwarding = build_forwarding_state(&snapshot);
        assert!(!forwarding.lladdrless_egress.contains(&42));
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let syn_frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(192, 168, 99, 50),
            40_004,
            443,
            crate::tcp_flags::TCP_SYN,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let syn_meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn_frame.len() as u16);
        let (batch, _dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &syn_frame,
            syn_meta,
            &reinjector,
            &exceptions,
        );

        assert_eq!(batch.validated_packets, 1);
        assert_eq!(batch.neighbor_miss_packets, 1);
        assert_eq!(
            binding.pending_neigh.len(),
            1,
            "#10311 control: ordinary egress must still buffer in pending_neigh"
        );
        assert_eq!(reinjector.status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert!(reinjector.test_enqueued_delegated().is_empty());
    }

    // Control 2: GRE-decapped -> non-lladdrless egress increments
    // pending_neigh_decap_drops and drops at #11326 with
    // slow_path_ingress_identity_lost.
    {
        let snapshot = xfrmi_gre_decap_snapshot_19213(false, None);
        let forwarding = build_forwarding_state(&snapshot);
        assert!(!forwarding.lladdrless_egress.contains(&42));
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let inner = build_gre_inner_tcp_syn_packet_v4(Ipv4Addr::new(192, 168, 99, 51));
        let outer = build_gre_to_self_outer_frame_v4(80, &inner);
        let meta = gre_to_self_outer_meta(80, outer.len());
        let (batch, _dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &outer,
            meta,
            &reinjector,
            &exceptions,
        );

        assert_eq!(batch.validated_packets, 1);
        assert_eq!(batch.neighbor_miss_packets, 1);
        assert!(binding.pending_neigh.is_empty());
        assert_eq!(
            binding
                .live
                .pending_neigh_decap_drops
                .load(Ordering::Relaxed),
            1,
            "#1902 control: GRE-decap -> ordinary egress must count pending_neigh_decap_drops"
        );
        assert_eq!(binding.live.slow_path_drops.load(Ordering::Relaxed), 1);
        assert_eq!(reinjector.status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert!(reinjector.test_enqueued_delegated().is_empty());
        assert_eq!(
            exceptions
                .lock()
                .expect("exceptions")
                .back()
                .expect("slow-path exception")
                .reason(),
            "slow_path_ingress_identity_lost"
        );
    }
}

/// #19213 direct boundary unit test: `slow_path_route_identity_requires_drop`
/// admits ONLY unstamped direct-MAIN (`install_table_domain == 0`, direct
/// `inet.0`/`inet6.0` match with no `next-table` or non-MAIN instance)
/// `MissingNeighbor` whose egress is in `lladdrless_egress`, while refusing
/// VRF-stamped `lladdrless_egress`, missing `post_nat_dst`, ordinary link-layer
/// `MissingNeighbor`, and stamped `NoRoute`/`ForwardCandidate` fallbacks.
#[test]
fn slow_path_route_identity_lladdrless_matrix_19213() {
    use crate::afxdp::tx::dispatch::slow_path_route_identity_requires_drop;

    let snapshot = xfrmi_outbound_snapshot_19213(true, None, false, "permit");
    let forwarding = build_forwarding_state(&snapshot);
    let xfrmi_dst = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 99, 10)));

    let make = |disposition, egress_ifindex, table_domain, tunnel_endpoint_id| SessionDecision {
        resolution: ForwardingResolution {
            source_ifindex: 0,
            disposition,
            local_ifindex: 0,
            egress_ifindex,
            tx_ifindex: egress_ifindex,
            tunnel_endpoint_id,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 5, 5, 2))),
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: table_domain,
        install_table_check: if table_domain != 0 { 1 } else { 0 },
    };

    assert!(
        !slow_path_route_identity_requires_drop(
            make(ForwardingDisposition::MissingNeighbor, 42, 0, 0),
            &forwarding,
            xfrmi_dst,
        ),
        "unstamped direct-MAIN lladdrless_egress MissingNeighbor must be admitted"
    );
    assert!(
        slow_path_route_identity_requires_drop(
            make(ForwardingDisposition::MissingNeighbor, 42, 0, 0),
            &forwarding,
            None,
        ),
        "missing post_nat_dst must fail closed"
    );
    assert!(
        slow_path_route_identity_requires_drop(
            make(ForwardingDisposition::MissingNeighbor, 42, 123, 0),
            &forwarding,
            xfrmi_dst,
        ),
        "VRF-stamped lladdrless_egress MissingNeighbor must still drop (#11326)"
    );
    assert!(
        slow_path_route_identity_requires_drop(
            make(ForwardingDisposition::MissingNeighbor, 12, 0, 0),
            &forwarding,
            xfrmi_dst,
        ),
        "unstamped MAIN ordinary Ethernet MissingNeighbor must still drop (#11326)"
    );
    assert!(
        slow_path_route_identity_requires_drop(
            make(ForwardingDisposition::NoRoute, 42, 123, 0),
            &forwarding,
            xfrmi_dst,
        ),
        "VRF-stamped NoRoute must still drop (#11326)"
    );
    assert!(
        slow_path_route_identity_requires_drop(
            make(ForwardingDisposition::ForwardCandidate, 42, 123, 0),
            &forwarding,
            xfrmi_dst,
        ),
        "VRF-stamped ForwardCandidate fallback must still drop (#11326)"
    );
    assert!(
        !slow_path_route_identity_requires_drop(
            make(ForwardingDisposition::ForwardCandidate, 42, 0, 0),
            &forwarding,
            xfrmi_dst,
        ),
        "unstamped ForwardCandidate is not dropped by route-identity gate"
    );
    assert!(
        !slow_path_route_identity_requires_drop(
            make(ForwardingDisposition::LocalDelivery, 42, 123, 0),
            &forwarding,
            xfrmi_dst,
        ),
        "stamped LocalDelivery is not dropped by route-identity gate"
    );
    assert!(
        !slow_path_route_identity_requires_drop(
            make(ForwardingDisposition::MissingNeighbor, 42, 123, 7),
            &forwarding,
            xfrmi_dst,
        ),
        "tunnel_endpoint_id != 0 is exempt from the non-tunnel gate"
    );
}

/// #19213 R1 Finding 1: a VRF-stamped `xfrmi` fail-closed drop whose ingress
/// packet matched an actively held persistent-NAT lease MUST NOT call
/// `rollback_persistent_inbound_hold` (since the hold is never acquired before
/// `pending_installed`), leaving the live lease's `inbound_flows` refcount
/// intact for the existing inbound session.
#[test]
fn lladdrless_xfrmi_vrf_drop_preserves_active_persistent_nat_lease_hold_19213() {
    use crate::nat::PersistentNatPermit;
    use crate::slowpath::SlowPathReinjector;

    const XFRMI_IFINDEX: i32 = 42;
    let vrf_name = "vrf-blue";
    let vrf_domain = crate::session::install_table_identity(vrf_name).0;
    let mut snapshot = nat_snapshot();
    snapshot.default_policy = "deny".to_string();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "wan-to-lan".to_string(),
        from_zone: "wan".to_string(),
        to_zone: "lan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    }];
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "persistent-vrf-snat".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["192.168.99.0/24".to_string()],
        pool_name: "persistent-pool".to_string(),
        pool_addresses: vec!["172.16.80.99".to_string()],
        port_low: 40_000,
        port_high: 40_010,
        persistent_nat: true,
        persistent_nat_permit_any_remote_host: true,
        persistent_nat_permit: "any-remote-host".to_string(),
        persistent_nat_inactivity_timeout: 300,
        ..Default::default()
    }];
    if let Some(wan) = snapshot.interfaces.iter_mut().find(|i| i.ifindex == 12) {
        wan.routing_instance = vrf_name.to_string();
        wan.routing_domain = vrf_domain;
    }
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "st0.0".to_string(),
        zone: "lan".to_string(),
        egress_zone: "lan".to_string(),
        routing_instance: vrf_name.to_string(),
        routing_domain: vrf_domain,
        linux_name: "xfrm0".to_string(),
        ifindex: XFRMI_IFINDEX,
        redundancy_group: 1,
        mtu: 1400,
        tunnel: true,
        secure_tunnel: true,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.5.5.1/30".to_string(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snapshot.routes.push(RouteSnapshot {
        table: format!("{vrf_name}.inet.0"),
        family: "inet".to_string(),
        destination: "192.168.99.0/24".to_string(),
        next_hops: vec!["10.5.5.2".to_string()],
        preference: 5,
        ..Default::default()
    });
    let snapshot = v5(snapshot);
    let forwarding = build_forwarding_state(&snapshot);
    assert!(forwarding.lladdrless_egress.contains(&XFRMI_IFINDEX));

    // Mint an outbound persistent-NAT lease in `vrf_domain`, release the
    // outbound flow, and anchor ONE active inbound hold (`inbound_flows == 1`).
    let internal_ip = Ipv4Addr::new(192, 168, 99, 10);
    let internal_port = 12_345;
    let mut counter = None;
    let scope = crate::nat::NatScopeCtx {
        routing_domain: vrf_domain,
        ..Default::default()
    };
    let minted = match crate::nat::match_source_nat_result_for_tuple(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &scope,
        "lan",
        "wan",
        IpAddr::V4(internal_ip),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        Some(PROTO_TCP),
        internal_port,
        80,
        None,
        None,
        1_000_000_000,
        false,
        false,
        crate::nat::NatHolder::Untracked,
        &mut counter,
    ) {
        crate::nat::SourceNatLookup::Matched(d) => d,
        other => panic!("fixture: persistent SNAT mint must match, got {other:?}"),
    };
    let mapped_ip = match minted.rewrite_src {
        Some(IpAddr::V4(ip)) => ip,
        other => panic!("fixture: expected IPv4 mapped_ip, got {other:?}"),
    };
    let mapped_port = minted.rewrite_src_port.expect("fixture: mapped_port");
    let outbound_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(internal_ip),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        src_port: internal_port,
        dst_port: 80,
        discriminator: Default::default(),
        routing_domain: vrf_domain,
    };
    crate::nat::release_source_nat_allocation_for_worker(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &outbound_key,
        minted,
        false,
        1_000_000_001,
        0,
    );
    let lease_key = crate::nat::PersistentSourceKey {
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(internal_ip),
        src_port: internal_port,
        routing_scope: vrf_domain,
        remote: None,
    };
    let active_hold = crate::afxdp::poll_descriptor::acquire_persistent_inbound_hold(
        &forwarding,
        Some(lease_key),
        NatDecision {
            rewrite_dst: Some(IpAddr::V4(internal_ip)),
            rewrite_dst_port: Some(internal_port),
            ..Default::default()
        },
        1_500_000_000,
    );
    assert!(
        active_hold.is_some(),
        "fixture: active inbound hold acquired"
    );

    let read_inbound_flows = || {
        forwarding.source_nat_rules[0]
            .pool_allocator
            .debug_persistent_lease_for_flow(
                &crate::nat::SourceNatFlowKey {
                    protocol: PROTO_TCP,
                    src_ip: IpAddr::V4(internal_ip),
                    dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                    src_port: internal_port,
                    dst_port: 80,
                    routing_scope: vrf_domain,
                },
                PersistentNatPermit::AnyRemoteHost,
            )
            .map(|l| l.inbound_flows)
    };
    assert_eq!(read_inbound_flows(), Some(1));

    // Send a second inbound packet matching the persistent lease on WAN
    // (`ifindex 12`, `vrf-blue`) that DNATs to `192.168.99.10:12345` -> `st0.0`
    // in `vrf-blue` and drops fail-closed with `slow_path_ingress_identity_lost`.
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    let mut inbound_frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(198, 51, 100, 20),
        mapped_ip,
        50_000,
        mapped_port,
        crate::tcp_flags::TCP_SYN,
        crate::afxdp::tests_support::TEST_WAN_MAC,
    );
    inbound_frame = tag_ike_frame_vlan80_10525(inbound_frame);
    let mut inbound_meta = txn_meta_v4(12, crate::tcp_flags::TCP_SYN, inbound_frame.len() as u16);
    inbound_meta.ingress_vlan_id = 80;
    inbound_meta.l3_offset = 18;
    inbound_meta.l4_offset = 38;
    inbound_meta.payload_offset = 58;

    let (batch, _dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &inbound_frame,
        inbound_meta,
        &reinjector,
        &exceptions,
    );

    assert_eq!(batch.validated_packets, 1);
    assert_eq!(batch.neighbor_miss_packets, 1);
    assert_eq!(batch.session_creates, 0);
    assert_eq!(sessions.len(), 0);
    assert_eq!(binding.scratch.scratch_recycle.len(), 1);
    assert_eq!(binding.live.slow_path_drops.load(Ordering::Relaxed), 1);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(
        exceptions
            .lock()
            .expect("exceptions")
            .back()
            .expect("slow-path exception")
            .reason(),
        "slow_path_ingress_identity_lost"
    );
    assert_eq!(
        read_inbound_flows(),
        Some(1),
        "#19213: VRF xfrmi fail-closed drop must NOT decrement an unacquired persistent-NAT inbound_flows refcount"
    );
}

/// #19213 R1 Finding 2: a default-instance packet (`install_table_domain == 0`)
/// matching a `next-table fi-vpn.inet.0` route whose target table resolves to
/// `st0.0` MUST fail closed with `slow_path_ingress_identity_lost` (zero
/// `pending_neigh`, zero session seeding, zero TUN enqueues), because the
/// kernel's `nextTableManager` scopes `ip rule`s to `DefaultInstanceIngressIfaces`
/// (which never includes `xpf-usp1`), so reinjecting onto q0 would fall through
/// to kernel MAIN's fallback route and leak IPsec plaintext!
#[test]
fn lladdrless_xfrmi_default_instance_next_table_drops_ingress_identity_lost_19213() {
    use crate::slowpath::SlowPathReinjector;

    const XFRMI_IFINDEX: i32 = 42;
    // `st0.0` lives in `fi-vpn` with `routing_domain == 0` (so default-instance
    // ingress stamps `install_table_domain == 0` on the resolved decision).
    // Pre-R1 the `install_table_domain == 0` check alone would have admitted
    // this `next-table` route onto `xpf-usp1` q0, losing `iif` and leaking
    // plaintext onto `inet.0`'s fallback route.
    for next_table_route in [true, false] {
        let mut snapshot = nat_snapshot();
        snapshot.default_policy = "deny".to_string();
        snapshot.policies = vec![PolicyRuleSnapshot {
            name: "lan-to-vpn".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "permit".to_string(),
            ..Default::default()
        }];
        snapshot.interfaces.push(InterfaceSnapshot {
            name: "st0.0".to_string(),
            zone: "wan".to_string(),
            egress_zone: "wan".to_string(),
            routing_instance: "fi-vpn".to_string(),
            routing_domain: 0,
            linux_name: "xfrm0".to_string(),
            ifindex: XFRMI_IFINDEX,
            redundancy_group: 1,
            mtu: 1400,
            tunnel: true,
            secure_tunnel: true,
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "10.5.5.1/30".to_string(),
                scope: 0,
                ..Default::default()
            }],
            ..Default::default()
        });
        // Default-instance `inet.0` hands `192.168.99.0/24` off to
        // `fi-vpn.inet.0` via `next-table` (while a `0.0.0.0/0` WAN fallback
        // also exists in `inet.0`).
        snapshot.routes.push(RouteSnapshot {
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "192.168.99.0/24".to_string(),
            next_table: "fi-vpn.inet.0".to_string(),
            next_table_route,
            preference: 5,
            ..Default::default()
        });
        snapshot.routes.push(RouteSnapshot {
            table: "fi-vpn.inet.0".to_string(),
            family: "inet".to_string(),
            destination: "192.168.99.0/24".to_string(),
            next_hops: vec!["10.5.5.2".to_string()],
            preference: 5,
            ..Default::default()
        });
        let snapshot = v5(snapshot);
        let forwarding = build_forwarding_state(&snapshot);
        assert!(forwarding.lladdrless_egress.contains(&XFRMI_IFINDEX));
        assert!(
            !crate::afxdp::forwarding::direct_main_table_resolves_lladdrless_egress(
                &forwarding,
                IpAddr::V4(Ipv4Addr::new(192, 168, 99, 10)),
                XFRMI_IFINDEX,
            ),
            "#19213: next-table route (next_table_route={next_table_route}) in inet.0 must not qualify as direct MAIN xfrmi"
        );

        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let syn_frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(192, 168, 99, 10),
            40_010,
            443,
            crate::tcp_flags::TCP_SYN,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let syn_meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn_frame.len() as u16);
        let (batch, _dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &syn_frame,
            syn_meta,
            &reinjector,
            &exceptions,
        );

        assert_eq!(batch.validated_packets, 1);
        assert_eq!(
            batch.neighbor_miss_packets, 1,
            "next_table_route={next_table_route}: route must resolve to st0.0 MissingNeighbor"
        );
        assert_eq!(batch.session_creates, 0);
        assert_eq!(sessions.len(), 0);
        assert_eq!(binding.scratch.scratch_recycle.len(), 1);
        assert!(binding.pending_neigh.is_empty());
        assert_eq!(binding.live.slow_path_drops.load(Ordering::Relaxed), 1);
        assert_eq!(reinjector.status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert!(reinjector.test_enqueued_delegated().is_empty());
        assert_eq!(
            exceptions
                .lock()
                .expect("exceptions")
                .back()
                .expect("slow-path exception")
                .reason(),
            "slow_path_ingress_identity_lost"
        );
    }
}

/// #19213 R1 Finding 3: egress interface output firewall filters
/// (`filter_output_v4` on `st0.0`) MUST be enforced on BOTH session misses
/// (blocking before session seed and rolling back SNAT) AND established
/// session hits (blocking before Adjudicated q0 reinject).
#[test]
fn lladdrless_xfrmi_egress_output_filter_discard_blocks_miss_and_hit_19213() {
    use crate::slowpath::SlowPathReinjector;

    // Part 1: miss-path discard on post-NAT dst port 8443 -> zero session,
    // zero TUN enqueues, transit_output_filter_drops == 1, UMEM recycled once.
    {
        let mut snapshot = xfrmi_outbound_snapshot_19213(true, None, true, "permit");
        if let Some(st0) = snapshot.interfaces.iter_mut().find(|i| i.ifindex == 42) {
            st0.filter_output_v4 = "st0-out-block".to_string();
        }
        snapshot.filters.push(FirewallFilterSnapshot {
            name: "st0-out-block".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "drop-8443".to_string(),
                    protocols: vec!["tcp".to_string()],
                    destination_ports: vec!["8443".to_string()],
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-rest".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        let forwarding = build_forwarding_state(&snapshot);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let syn_frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(192, 168, 99, 10),
            40_020,
            8443,
            crate::tcp_flags::TCP_SYN,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let syn_meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn_frame.len() as u16);
        let (batch, _dbg) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &syn_frame,
            syn_meta,
            &reinjector,
            &exceptions,
        );

        assert_eq!(batch.transit_output_filter_drops, 1);
        assert_eq!(batch.session_creates, 0);
        assert_eq!(sessions.len(), 0);
        assert_eq!(binding.scratch.scratch_recycle.len(), 1);
        assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(
            exceptions
                .lock()
                .expect("exceptions")
                .back()
                .expect("output filter drop exception")
                .reason(),
            "transit_output_filter_drop"
        );
    }

    // Part 2: established hit whose newly applied `filter_output_v4` on `st0.0`
    // discards the post-SNAT source (`10.5.5.1/32`) must drop Packet 2 before
    // Adjudicated q0 reinject.
    {
        let snapshot_allow = xfrmi_outbound_snapshot_19213(true, None, true, "permit");
        let forwarding_allow = build_forwarding_state(&snapshot_allow);
        let mut snapshot_block = xfrmi_outbound_snapshot_19213(true, None, true, "permit");
        if let Some(st0) = snapshot_block
            .interfaces
            .iter_mut()
            .find(|i| i.ifindex == 42)
        {
            st0.filter_output_v4 = "st0-out-drop-snat".to_string();
        }
        snapshot_block.filters.push(FirewallFilterSnapshot {
            name: "st0-out-drop-snat".to_string(),
            family: "inet".to_string(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-snat-src".to_string(),
                source_addresses: vec!["10.5.5.1/32".to_string()],
                source_constrained: true,
                action: "discard".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        });
        let forwarding_block = build_forwarding_state(&snapshot_block);

        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let syn_frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(192, 168, 99, 10),
            40_021,
            443,
            crate::tcp_flags::TCP_SYN,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let syn_meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn_frame.len() as u16);
        let (batch1, _) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding_allow,
            &ha_state,
            &syn_frame,
            syn_meta,
            &reinjector,
            &exceptions,
        );
        assert_eq!(batch1.session_creates, 1);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(reinjector.adjudicated_status().queued_packets, 1);

        binding.scratch.scratch_recycle.clear();
        let ack_frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(192, 168, 99, 10),
            40_021,
            443,
            crate::tcp_flags::TCP_ACK,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let ack_meta = txn_meta_v4(24, crate::tcp_flags::TCP_ACK, ack_frame.len() as u16);
        let (batch2, _) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding_block,
            &ha_state,
            &ack_frame,
            ack_meta,
            &reinjector,
            &exceptions,
        );
        assert_eq!(batch2.session_hits, 1);
        assert_eq!(
            batch2.transit_output_filter_drops, 1,
            "#19213: established xfrmi hit must enforce post-SNAT filter_output_v4"
        );
        assert_eq!(binding.scratch.scratch_recycle.len(), 1);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(
            reinjector.adjudicated_status().queued_packets,
            1,
            "#19213: output-filter-dropped hit must not enqueue to TUN"
        );
        assert_eq!(
            exceptions
                .lock()
                .expect("exceptions")
                .back()
                .expect("output filter drop exception")
                .reason(),
            "transit_output_filter_drop"
        );
    }
}

/// #19213 R1 Finding 5: transit forwarding hygiene on `lladdrless_egress`
/// (`xfrmi`):
///  1. `tcp_mss_all_tcp` clamps TCP SYN MSS in the Adjudicated q0 L3 packet.
///  2. TTL=1 on native LAN -> xfrmi emits local ICMP Time Exceeded without
///     seeding a session or reinjecting to TUN.
///  3. TTL=1 on GRE-decapped inner -> xfrmi suppresses TE (#14642) and drops
///     without seeding a session or reinjecting to TUN.
///  4. #9950 overlapping IPv4 fragment targeting `st0.0` is rejected without
///     reinjecting to TUN.
#[test]
fn lladdrless_xfrmi_mss_clamp_and_ttl_expiry_hygiene_19213() {
    use crate::slowpath::SlowPathReinjector;

    // 1. TCP SYN with MSS=1460 clamped to `tcp_mss_all_tcp = 1360`.
    {
        let mut snapshot = xfrmi_outbound_snapshot_19213(true, None, false, "permit");
        snapshot.flow.tcp_mss_all_tcp = 1360;
        let forwarding = build_forwarding_state(&snapshot);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        reinjector.enable_test_packet_capture();
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let src_ip = Ipv4Addr::new(10, 0, 61, 102);
        let dst_ip = Ipv4Addr::new(192, 168, 99, 10);
        let mut frame = Vec::with_capacity(58);
        frame.extend_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC);
        frame.extend_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&44u16.to_be_bytes()); // 20 IP + 24 TCP
        ip[8] = 64;
        ip[9] = PROTO_TCP;
        ip[12..16].copy_from_slice(&src_ip.octets());
        ip[16..20].copy_from_slice(&dst_ip.octets());
        let ip_csum = crate::afxdp::frame::checksum16(&ip);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        frame.extend_from_slice(&ip);
        let mut tcp = [0u8; 24];
        tcp[0..2].copy_from_slice(&40_030u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 6 << 4; // 24 bytes (20 + 4-byte MSS option)
        tcp[13] = crate::tcp_flags::TCP_SYN;
        tcp[14..16].copy_from_slice(&0xfaf0u16.to_be_bytes());
        tcp[20..24].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS = 1460
        let tcp_csum = crate::afxdp::frame::checksum16_ipv4(src_ip, dst_ip, PROTO_TCP, &tcp);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
        frame.extend_from_slice(&tcp);

        let mut meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, frame.len() as u16);
        meta.payload_offset = 58;
        let (_batch, _) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            &reinjector,
            &exceptions,
        );
        let captured = reinjector.test_enqueued_packets();
        assert_eq!(captured.len(), 1);
        let l3 = &captured[0].1;
        assert_eq!(
            u16::from_be_bytes([l3[42], l3[43]]),
            1360,
            "#19213: lladdrless xfrmi reinject must clamp SYN MSS to tcp_mss_all_tcp"
        );
    }

    // 2. Native LAN TTL=1 -> emits local ICMP Time Exceeded in scratch_forwards,
    // zero session, zero TUN enqueue.
    {
        let mut snapshot = xfrmi_outbound_snapshot_19213(true, None, true, "permit");
        snapshot.neighbors.push(NeighborSnapshot {
            interface: "reth1.0".to_string(),
            ifindex: 24,
            family: "inet".to_string(),
            ip: "10.0.61.102".to_string(),
            mac: "ba:86:e9:f6:4b:d5".to_string(),
            state: "reachable".to_string(),
            ..Default::default()
        });
        let forwarding = build_forwarding_state(&snapshot);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let mut ttl1_frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(192, 168, 99, 10),
            40_031,
            443,
            crate::tcp_flags::TCP_SYN,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        ttl1_frame[14 + 8] = 1; // TTL = 1
        ttl1_frame[14 + 10] = 0;
        ttl1_frame[14 + 11] = 0;
        let csum = crate::afxdp::frame::checksum16(&ttl1_frame[14..34]);
        ttl1_frame[14 + 10..14 + 12].copy_from_slice(&csum.to_be_bytes());
        let meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, ttl1_frame.len() as u16);

        let (batch, _) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &ttl1_frame,
            meta,
            &reinjector,
            &exceptions,
        );
        assert_eq!(batch.session_creates, 0);
        assert_eq!(sessions.len(), 0);
        assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(
            binding.scratch.scratch_forwards.len(),
            1,
            "#19213: native LAN TTL=1 -> xfrmi must emit local ICMP Time Exceeded"
        );
    }

    // 3. GRE-decapped inner TTL=1 -> #14642 suppresses TE, zero scratch_forwards,
    // zero session, zero TUN enqueue, recycled once.
    {
        let snapshot = xfrmi_gre_decap_snapshot_19213(true, None);
        let forwarding = build_forwarding_state(&snapshot);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let mut inner = build_gre_inner_tcp_syn_packet_v4(Ipv4Addr::new(192, 168, 99, 25));
        inner[8] = 1; // inner TTL = 1
        inner[10] = 0;
        inner[11] = 0;
        let csum = crate::afxdp::frame::checksum16(&inner[..20]);
        inner[10..12].copy_from_slice(&csum.to_be_bytes());
        let outer = build_gre_to_self_outer_frame_v4(80, &inner);
        let meta = gre_to_self_outer_meta(80, outer.len());

        let (batch, _) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &outer,
            meta,
            &reinjector,
            &exceptions,
        );
        assert_eq!(batch.session_creates, 0);
        assert_eq!(sessions.len(), 0);
        assert_eq!(binding.scratch.scratch_forwards.len(), 0);
        assert_eq!(binding.scratch.scratch_recycle.len(), 1);
        assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
    }

    // 4. #9950 overlapping IPv4 fragment on `st0.0` is rejected without
    // reinjecting the overlapping fragment to TUN.
    {
        let snapshot = xfrmi_outbound_snapshot_19213(true, None, false, "permit");
        let forwarding = build_forwarding_state(&snapshot);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let src = Ipv4Addr::new(10, 0, 61, 102);
        let dst = Ipv4Addr::new(192, 168, 99, 60);
        let build_frag = |frag_off: u16, payload: &[u8]| {
            let mut f = Vec::with_capacity(14 + 20 + payload.len());
            f.extend_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC);
            f.extend_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
            f.extend_from_slice(&0x0800u16.to_be_bytes());
            let mut ip = [0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
            ip[4..6].copy_from_slice(&0x1921u16.to_be_bytes());
            ip[6..8].copy_from_slice(&frag_off.to_be_bytes());
            ip[8] = 64;
            ip[9] = PROTO_UDP;
            ip[12..16].copy_from_slice(&src.octets());
            ip[16..20].copy_from_slice(&dst.octets());
            let csum = crate::afxdp::frame::checksum16(&ip);
            ip[10..12].copy_from_slice(&csum.to_be_bytes());
            f.extend_from_slice(&ip);
            f.extend_from_slice(payload);
            f
        };
        let frag_meta = |len: usize| {
            let s = src.octets();
            let d = dst.octets();
            UserspaceDpMeta {
                magic: USERSPACE_META_MAGIC,
                version: USERSPACE_META_VERSION,
                length: std::mem::size_of::<UserspaceDpMeta>() as u16,
                ingress_ifindex: 24,
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_UDP,
                pkt_len: len as u16,
                l3_offset: 14,
                l4_offset: 34,
                flow_src_port: 40_032,
                flow_dst_port: 443,
                flow_src_addr: [s[0], s[1], s[2], s[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                flow_dst_addr: [d[0], d[1], d[2], d[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                config_generation: 7,
                fib_generation: 9,
                ..UserspaceDpMeta::default()
            }
        };

        // First fragment: offset 0, MF=1, 16 bytes (UDP hdr + 8B payload).
        let mut udp_head = [0u8; 16];
        udp_head[0..2].copy_from_slice(&40_032u16.to_be_bytes());
        udp_head[2..4].copy_from_slice(&443u16.to_be_bytes());
        udp_head[4..6].copy_from_slice(&24u16.to_be_bytes());
        let f1 = build_frag(0x2000, &udp_head);
        let (_b1, _) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &f1,
            frag_meta(f1.len()),
            &reinjector,
            &exceptions,
        );
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(reinjector.adjudicated_status().queued_packets, 1);

        // Second fragment: offset 1 (8 bytes) overlaps bytes [8..16) of f1!
        binding.scratch.scratch_recycle.clear();
        let f2 = build_frag(0x0001, &[0xBB; 16]);
        let (_b2, _) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &f2,
            frag_meta(f2.len()),
            &reinjector,
            &exceptions,
        );
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(
            reinjector.adjudicated_status().queued_packets,
            1,
            "#19213/#9950: overlapping fragment to lladdrless xfrmi must be dropped"
        );
        assert_eq!(binding.scratch.scratch_recycle.len(), 1);
    }
}

/// #19213 R1 Finding 6: IPv6 parity — direct-MAIN IPv6 LAN -> xfrmi admits via
/// `Adjudicated` q0 and recycles once, while VRF-stamped IPv6 LAN -> xfrmi
/// fails closed with `slow_path_ingress_identity_lost` and zero session seed.
#[test]
fn lladdrless_xfrmi_ipv6_main_admits_and_vrf_drops_19213() {
    use crate::slowpath::SlowPathReinjector;

    let build_v6_snapshot = |vrf: Option<&str>| {
        const XFRMI_IFINDEX: i32 = 42;
        let mut snapshot = nat_snapshot();
        snapshot.default_policy = "deny".to_string();
        snapshot.policies = vec![PolicyRuleSnapshot {
            name: "lan-to-vpn-v6".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "permit".to_string(),
            ..Default::default()
        }];
        let ri = vrf.unwrap_or("").to_string();
        let ri_domain = vrf
            .map(|name| crate::session::install_table_identity(name).0)
            .unwrap_or(0);
        let table = match vrf {
            Some(name) => format!("{name}.inet6.0"),
            None => "inet6.0".to_string(),
        };
        if let Some(lan) = snapshot.interfaces.iter_mut().find(|i| i.ifindex == 24) {
            lan.routing_instance = ri.clone();
            lan.routing_domain = ri_domain;
            lan.addresses.push(InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8:61::1/64".to_string(),
                scope: 0,
                ..Default::default()
            });
        }
        snapshot.interfaces.push(InterfaceSnapshot {
            name: "st0.0".to_string(),
            zone: "wan".to_string(),
            egress_zone: "wan".to_string(),
            routing_instance: ri,
            routing_domain: ri_domain,
            linux_name: "xfrm0".to_string(),
            ifindex: XFRMI_IFINDEX,
            redundancy_group: 1,
            mtu: 1400,
            tunnel: true,
            secure_tunnel: true,
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8:55::1/64".to_string(),
                scope: 0,
                ..Default::default()
            }],
            ..Default::default()
        });
        snapshot.routes.push(RouteSnapshot {
            table,
            family: "inet6".to_string(),
            destination: "2001:db8:99::/48".to_string(),
            next_hops: vec!["2001:db8:55::2".to_string()],
            preference: 5,
            ..Default::default()
        });
        v5(snapshot)
    };

    let src_v6: Ipv6Addr = "2001:db8:61::102".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8:99::10".parse().unwrap();

    // Case A: direct-MAIN IPv6 -> xfrmi admits via Adjudicated q0.
    {
        let snapshot = build_v6_snapshot(None);
        let forwarding = build_forwarding_state(&snapshot);
        assert!(forwarding.lladdrless_egress.contains(&42));
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        reinjector.enable_test_packet_capture();
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let syn_frame = build_txn_tcp_syn_frame_v6(
            src_v6,
            dst_v6,
            40_040,
            443,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let syn_meta = txn_meta_v6(24, syn_frame.len());
        let (batch, _) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &syn_frame,
            syn_meta,
            &reinjector,
            &exceptions,
        );
        assert_eq!(batch.validated_packets, 1);
        assert_eq!(batch.neighbor_miss_packets, 1);
        assert_eq!(batch.session_creates, 1);
        assert_eq!(binding.scratch.scratch_recycle.len(), 1);
        assert!(binding.pending_neigh.is_empty());
        assert_eq!(binding.live.slow_path_drops.load(Ordering::Relaxed), 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(reinjector.adjudicated_status().queued_packets, 1);
        assert_eq!(reinjector.test_enqueued_delegated(), vec![false]);
        let captured = reinjector.test_enqueued_packets();
        assert_eq!(captured.len(), 1);
        assert_eq!(&captured[0].1[24..40], &dst_v6.octets());
    }

    // Case B: VRF-stamped IPv6 -> xfrmi fails closed with zero session seed.
    {
        let snapshot = build_v6_snapshot(Some("vrf-blue"));
        let forwarding = build_forwarding_state(&snapshot);
        assert!(forwarding.lladdrless_egress.contains(&42));
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("ge-0-0-1");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
        let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

        let syn_frame = build_txn_tcp_syn_frame_v6(
            src_v6,
            dst_v6,
            40_041,
            443,
            crate::afxdp::tests_support::TEST_LAN_MAC,
        );
        let syn_meta = txn_meta_v6(24, syn_frame.len());
        let (batch, _) = txn_run_descriptor_with_reinjector_and_exceptions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &syn_frame,
            syn_meta,
            &reinjector,
            &exceptions,
        );
        assert_eq!(batch.validated_packets, 1);
        assert_eq!(batch.neighbor_miss_packets, 1);
        assert_eq!(batch.session_creates, 0);
        assert_eq!(sessions.len(), 0);
        assert_eq!(binding.scratch.scratch_recycle.len(), 1);
        assert!(binding.pending_neigh.is_empty());
        assert_eq!(binding.live.slow_path_drops.load(Ordering::Relaxed), 1);
        assert_eq!(reinjector.adjudicated_status().queued_packets, 0);
        assert_eq!(reinjector.delegated_status().queued_packets, 0);
        assert_eq!(
            exceptions
                .lock()
                .expect("exceptions")
                .back()
                .expect("slow-path exception")
                .reason(),
            "slow_path_ingress_identity_lost"
        );
    }
}

/// #19213 R1 Finding 6: DNAT -> `xfrmi` on BOTH miss and established hit must
/// evaluate direct-MAIN identity against the post-DNAT destination, apply the
/// DNAT rewrite into the Adjudicated q0 L3 packet, charge `dnat_packets`, and
/// recycle UMEM frames once per packet.
#[test]
fn lladdrless_xfrmi_dnat_miss_and_hit_reinjects_translated_dst_19213() {
    use crate::slowpath::SlowPathReinjector;

    let mut snapshot = xfrmi_outbound_snapshot_19213(true, None, false, "permit");
    snapshot.destination_nat_rules = vec![DestinationNATRuleSnapshot {
        name: "dnat-to-vpn".to_string(),
        from_zone: "lan".to_string(),
        destination_address: "10.99.99.10".to_string(),
        destination_port: 443,
        protocol: "tcp".to_string(),
        pool_address: "192.168.99.77".to_string(),
        pool_port: 8443,
        ..Default::default()
    }];
    let forwarding = build_forwarding_state(&snapshot);
    assert!(forwarding.lladdrless_egress.contains(&42));
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("ge-0-0-1");
    let mut sessions = SessionTable::new();
    let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
    reinjector.enable_test_packet_capture();
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));

    // Packet 1: miss (VIP 10.99.99.10:443 -> DNAT 192.168.99.77:8443 via st0.0).
    let syn_frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 99, 99, 10),
        40_050,
        443,
        crate::tcp_flags::TCP_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn_frame.len() as u16);
    let (batch1, _) = txn_run_descriptor_with_reinjector_and_exceptions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &syn_frame,
        syn_meta,
        &reinjector,
        &exceptions,
    );
    assert_eq!(batch1.session_creates, 1);
    assert_eq!(batch1.dnat_packets, 1);
    assert_eq!(binding.scratch.scratch_recycle.len(), 1);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 1);
    assert_eq!(reinjector.test_enqueued_delegated(), vec![false]);
    let captured1 = reinjector.test_enqueued_packets();
    assert_eq!(&captured1[0].1[16..20], &[192, 168, 99, 77]);
    assert_eq!(
        u16::from_be_bytes([captured1[0].1[22], captured1[0].1[23]]),
        8443
    );

    // Packet 2: established hit preserves the DNAT rewrite.
    binding.scratch.scratch_recycle.clear();
    let ack_frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 99, 99, 10),
        40_050,
        443,
        crate::tcp_flags::TCP_ACK,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ack_meta = txn_meta_v4(24, crate::tcp_flags::TCP_ACK, ack_frame.len() as u16);
    let (batch2, _) = txn_run_descriptor_with_reinjector_and_exceptions(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ack_frame,
        ack_meta,
        &reinjector,
        &exceptions,
    );
    assert_eq!(batch2.session_hits, 1);
    assert_eq!(batch2.session_creates, 0);
    assert_eq!(batch2.dnat_packets, 1);
    assert_eq!(binding.scratch.scratch_recycle.len(), 1);
    assert_eq!(reinjector.delegated_status().queued_packets, 0);
    assert_eq!(reinjector.adjudicated_status().queued_packets, 2);
    assert_eq!(reinjector.test_enqueued_delegated(), vec![false, false]);
    let captured2 = reinjector.test_enqueued_packets();
    assert_eq!(&captured2[1].1[16..20], &[192, 168, 99, 77]);
    assert_eq!(
        u16::from_be_bytes([captured2[1].1[22], captured2[1].1[23]]),
        8443
    );
}
