//! #18714: Sibling tests for `afxdp::ha::session_import` round-trip SNAT
//! preservation, allocator-aware `NatHolder::SharedAuthority` release
//! (interface SNAT, Pool A address-only <-> Pool B PAT, NAT64), and monotonic
//! `tcp_close_class` symmetry across `session_import`, `shared_ops::store`,
//! and `shared_ops::restamp`.

use super::*;
use std::sync::atomic::AtomicU64;

fn test_worker_handle(commands: Arc<crate::afxdp::WorkerCommandQueue>) -> WorkerHandle {
    WorkerHandle {
        stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands,
        session_export_ack: Arc::new(AtomicU64::new(0)),
        cos_status: Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
        cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
    }
}

fn test_coordinator(
    forwarding: ForwardingState,
) -> (Coordinator, Arc<crate::afxdp::WorkerCommandQueue>) {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(forwarding);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    (coordinator, commands)
}

fn test_synced_entry(
    key: SessionKey,
    nat: NatDecision,
    generation: u64,
    session_id: u64,
) -> SyncedSessionEntry {
    SyncedSessionEntry {
        created_ns: 0,
        last_activity_ns: 0,
        first_held_ns: 0,
        expires_after_ns: 0,
        seen_rg_epoch: 0,
        materialized_workers: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        key,
        decision: SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
                neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 11,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            nat_scope_ifindex: None,
            owner_rg_id: 1,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 1,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
        },
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0,
        generation,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 0,
        pptp_call_ids: 0,
        source_nat_static: Some(false),
        leak_incarnation: 0,
        persistent_lease_hold: None,
    }
}

fn seed_shared_entry(coordinator: &Coordinator, entry: &SyncedSessionEntry) {
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        entry,
    );
}

fn set_rg1_inactive(coordinator: &Coordinator) {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    coordinator
        .session_domain
        .rg_runtime
        .store(Arc::new(BTreeMap::from([(
            1,
            HAGroupRuntime {
                active: false,
                watchdog_timestamp: now_secs,
                lease: HAForwardingLease::Inactive,
            },
        )])));
}

/// #18714: round-tripped interface-SNAT import (`rewrite_src_port: None` ->
/// `Some(key.src_port)`, `source_nat_icmp: Some((8, 0))` -> `None`) on the
/// same non-zero `session_id` MUST:
/// 1. preserve `source_nat_icmp: Some((8, 0))` on both the published forward
///    row and its synthesized reverse companion;
/// 2. NOT falsely release `NatHolder::SharedAuthority` in `iface_nat_allocators`;
/// 3. NOT inherit `source_nat_icmp` on a same-`session_id` PAT port mismatch
///    (pinning `semantically_eq_forward` guard at `session_import.rs`);
/// 4. NOT inherit `source_nat_icmp` across a different `session_id`, and STILL
///    release the previous `NatHolder::SharedAuthority` on actual PAT port change.
#[test]
fn round_trip_interface_snat_preserves_icmp_and_shared_authority_18714() {
    let mut forwarding = ForwardingState::default();
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "iface-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            interface_mode: true,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
    forwarding.zone_name_to_id.insert("lan".to_string(), 1);
    forwarding.zone_name_to_id.insert("wan".to_string(), 2);
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());

    let (coordinator, _commands) = test_coordinator(forwarding);
    let snat_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
    let icmp_id: u16 = 0x4b99;
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_ICMP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: icmp_id,
        dst_port: 0,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let sid: u64 = (6u64 << 48) | 18_714;

    // 1. Seed a locally-originated interface-SNAT ICMP forward session
    //    (`rewrite_src_port: None`, `source_nat_icmp: Some((8, 0))`) held
    //    by worker 0 in `iface_nat_allocators`.
    let local_nat = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: None,
        source_nat_icmp: Some((8, 0)),
        ..NatDecision::default()
    };
    let mut previous = test_synced_entry(key.clone(), local_nat, 0, sid);
    previous.protocol = crate::ip_proto::PROTO_ICMP;
    previous.origin = SessionOrigin::ForwardFlow;
    assert!(crate::nat::reserve_synced_source_nat_allocation_for_worker(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &previous.key,
        local_nat,
        false,
        Some(("lan", "wan")),
        1_000,
        0,
        crate::nat::SyncedSourceNatDomains {
            source_nat_static: Some(false),
            ..Default::default()
        },
    ));
    let iface_alloc = coordinator
        .forwarding
        .iface_nat_allocators
        .allocator_if_present(snat_ip)
        .expect("interface allocator created for snat_ip");
    assert_eq!(iface_alloc.live_flow_count(), 1);
    seed_shared_entry(&coordinator, &previous);
    set_rg1_inactive(&coordinator);

    // 2. Round-tripped peer sync arrives with `rewrite_src_port: Some(icmp_id)`
    //    and BPF-mirror sweep `source_nat_icmp: None`, same `session_id`.
    let round_trip_nat = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: Some(icmp_id),
        source_nat_icmp: None,
        ..NatDecision::default()
    };
    let mut incoming = test_synced_entry(key.clone(), round_trip_nat, 1, sid);
    incoming.protocol = crate::ip_proto::PROTO_ICMP;
    assert_eq!(
        coordinator.session_domain.upsert_synced_session(incoming),
        SyncedImportOutcome::Applied
    );

    let stored_fwd = coordinator
        .sessions
        .synced
        .get_cloned(&key)
        .expect("published forward entry");
    assert_eq!(
        stored_fwd.decision.nat.source_nat_icmp,
        Some((8, 0)),
        "#18714: same-incarnation BPF-mirror sweep must preserve local source_nat_icmp"
    );
    let rev_key = reverse_session_key(&stored_fwd.key, stored_fwd.decision.nat);
    let stored_rev = coordinator
        .sessions
        .synced
        .get_cloned(&rev_key)
        .expect("synthesized reverse entry");
    assert_eq!(
        stored_rev.decision.nat.source_nat_icmp,
        Some((8, 0)),
        "#18714: synthesized reverse companion must inherit preserved source_nat_icmp"
    );

    // Release worker 0's local hold: NatHolder::SharedAuthority MUST STILL
    // keep the interface-SNAT identity occupied.
    crate::nat::release_source_nat_allocation_for_worker(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &key,
        local_nat,
        false,
        2_000,
        0,
    );
    assert_eq!(
        iface_alloc.live_flow_count(),
        1,
        "#18714: None -> Some(key.src_port) round-trip must NOT falsely release NatHolder::SharedAuthority"
    );

    // 3. Negative control A (S3-F2): SAME `session_id` with an ACTUAL PAT port
    //    mismatch (`Some(40_001) != icmp_id`) while previous carries
    //    `source_nat_icmp: Some((8, 0))` MUST NOT inherit `source_nat_icmp`
    //    AND must release the previous `SharedAuthority` tuple (occupancy stays 1).
    let pat_nat = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: Some(40_001),
        source_nat_icmp: None,
        ..NatDecision::default()
    };
    let mut pat_same_sid = test_synced_entry(key.clone(), pat_nat, 2, sid);
    pat_same_sid.protocol = crate::ip_proto::PROTO_ICMP;
    assert_eq!(
        coordinator.session_domain.upsert_synced_session(pat_same_sid),
        SyncedImportOutcome::Applied
    );
    let stored_pat = coordinator
        .sessions
        .synced
        .get_cloned(&key)
        .expect("PAT replacement stored");
    assert_eq!(
        stored_pat.decision.nat.source_nat_icmp, None,
        "#18714 S3-F2: same-session_id PAT port mismatch must NOT inherit prior source_nat_icmp"
    );
    assert_eq!(
        iface_alloc.live_flow_count(),
        1,
        "#18714: PAT port change must release displaced SharedAuthority (occupancy stays 1)"
    );

    // Re-seed `Some((8, 0))` on `sid`, then verify Negative control B: a
    // DIFFERENT `session_id` with semantically equal NAT must NOT inherit
    // `source_nat_icmp` across incarnations.
    let mut reseeded = test_synced_entry(
        key.clone(),
        NatDecision {
            source_nat_icmp: Some((8, 0)),
            ..round_trip_nat
        },
        3,
        sid,
    );
    reseeded.protocol = crate::ip_proto::PROTO_ICMP;
    assert_eq!(
        coordinator.session_domain.upsert_synced_session(reseeded),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coordinator
            .sessions
            .synced
            .get_cloned(&key)
            .expect("reseeded")
            .decision
            .nat
            .source_nat_icmp,
        Some((8, 0))
    );
    let sid2 = sid + 1;
    let mut new_incarnation = test_synced_entry(key.clone(), round_trip_nat, 4, sid2);
    new_incarnation.protocol = crate::ip_proto::PROTO_ICMP;
    assert_eq!(
        coordinator.session_domain.upsert_synced_session(new_incarnation),
        SyncedImportOutcome::Applied
    );
    let stored_new = coordinator
        .sessions
        .synced
        .get_cloned(&key)
        .expect("new incarnation stored");
    assert_eq!(
        stored_new.decision.nat.source_nat_icmp, None,
        "#18714 negative control: different session_id must NOT inherit prior source_nat_icmp"
    );

    // Clean teardown releases SharedAuthority down to 0.
    assert_eq!(
        coordinator
            .session_domain
            .delete_synced_session(key, false),
        SyncedDeleteOutcome::Applied
    );
    assert_eq!(
        iface_alloc.live_flow_count(),
        0,
        "delete_synced_session must release the remaining SharedAuthority hold"
    );
}

/// #18714 MAJOR-1: allocator-aware `NatHolder::SharedAuthority` retirement:
/// 1. Pool A (`address_only`, `rewrite_src_port: None`) <-> Pool B (PAT
///    allocating `rewrite_src_port: Some(key.src_port)`) must release the
///    displaced pool's `SharedAuthority` in both directions without leaking.
/// 2. NAT64 (`rewrite_src_port: Some(key.src_port)` -> `None`) must stay on
///    strict exact NAT equality so the previous NAT64 port is released.
#[test]
fn pool_mode_flip_and_nat64_port_drop_release_previous_shared_authority_18714() {
    // Cell 1: Pool A (address-only, `wan-a`) <-> Pool B (PAT at `src_port`, `wan-b`).
    // Built as independent per-rule allocators (as happens across distinct
    // rule/zone/VRF scopes or rule-carryover transitions) sharing translated IP
    // `203.0.113.2` so Pool A and Pool B hold separate `PortAllocator`s.
    {
        let mut pool_a = crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "pool-a-addr-only".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan-a".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "pool-a".to_string(),
            pool_addresses: vec!["203.0.113.2/32".to_string()],
            pool_no_translation: true,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
        let mut pool_b = crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "pool-b-pat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan-b".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "pool-b".to_string(),
            pool_addresses: vec!["203.0.113.2/32".to_string()],
            port_low: 1024,
            port_high: 65535,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
        let mut forwarding = ForwardingState::default();
        forwarding.source_nat_rules.append(&mut pool_a);
        forwarding.source_nat_rules.append(&mut pool_b);
        forwarding.zone_name_to_id.insert("lan".to_string(), 1);
        forwarding.zone_name_to_id.insert("wan-a".to_string(), 2);
        forwarding.zone_name_to_id.insert("wan-b".to_string(), 3);
        forwarding.zone_id_to_name.insert(1, "lan".to_string());
        forwarding.zone_id_to_name.insert(2, "wan-a".to_string());
        forwarding.zone_id_to_name.insert(3, "wan-b".to_string());

        let (coordinator, _commands) = test_coordinator(forwarding);
        let sport: u16 = 43_210;
        let pool_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            src_port: sport,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let sid: u64 = (6u64 << 48) | 18_715;
        let addr_only_nat = NatDecision {
            rewrite_src: Some(pool_ip),
            rewrite_src_port: None,
            ..NatDecision::default()
        };
        let pat_same_port_nat = NatDecision {
            rewrite_src: Some(pool_ip),
            rewrite_src_port: Some(sport),
            ..NatDecision::default()
        };

        // Import Pool A (address-only, egress_zone = 2 -> "wan-a").
        let mut entry_a = test_synced_entry(key.clone(), addr_only_nat, 1, sid);
        entry_a.metadata.egress_zone = 2;
        assert_eq!(
            coordinator.session_domain.upsert_synced_session(entry_a),
            SyncedImportOutcome::Applied
        );
        let alloc_a = &coordinator.forwarding.source_nat_rules[0].pool_allocator;
        let alloc_b = &coordinator.forwarding.source_nat_rules[1].pool_allocator;
        assert_eq!(alloc_a.live_flow_count(), 1, "premise: Pool A holds address-only flow");
        assert_eq!(alloc_b.live_flow_count(), 0, "premise: Pool B is initially empty");

        // Replace with Pool B (PAT allocating `sport == key.src_port`, egress_zone = 3 -> "wan-b").
        let mut entry_b = test_synced_entry(key.clone(), pat_same_port_nat, 2, sid);
        entry_b.metadata.egress_zone = 3;
        assert_eq!(
            coordinator.session_domain.upsert_synced_session(entry_b),
            SyncedImportOutcome::Applied
        );
        assert_eq!(
            alloc_a.live_flow_count(),
            0,
            "#18714 MAJOR-1: Pool A address-only SharedAuthority MUST be released when Pool B PAT replaces it"
        );
        assert_eq!(
            alloc_b.live_flow_count(),
            1,
            "#18714 MAJOR-1: Pool B PAT SharedAuthority must remain held"
        );

        // Symmetric direction: Pool B PAT (`Some(sport)`) -> Pool A address-only (`None`).
        let mut entry_a2 = test_synced_entry(key.clone(), addr_only_nat, 3, sid);
        entry_a2.metadata.egress_zone = 2;
        assert_eq!(
            coordinator.session_domain.upsert_synced_session(entry_a2),
            SyncedImportOutcome::Applied
        );
        assert_eq!(
            alloc_b.live_flow_count(),
            0,
            "#18714 MAJOR-1: Pool B PAT SharedAuthority MUST be released when Pool A address-only replaces it"
        );
        assert_eq!(
            alloc_a.live_flow_count(),
            1,
            "#18714 MAJOR-1: Pool A address-only SharedAuthority must remain held"
        );

        assert_eq!(
            coordinator
                .session_domain
                .delete_synced_session(key, false),
            SyncedDeleteOutcome::Applied
        );
        assert_eq!(alloc_a.live_flow_count(), 0);
        assert_eq!(alloc_b.live_flow_count(), 0);
    }

    // Cell 2: NAT64 (`rewrite_src_port: Some(key.src_port)` -> `None`).
    {
        let mut forwarding = ForwardingState::default();
        forwarding.nat64 = crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
            name: "nat64-wkp".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_addresses: vec!["203.0.113.2".to_string()],
            ..Default::default()
        }]);
        forwarding.zone_name_to_id.insert("lan".to_string(), 1);
        forwarding.zone_name_to_id.insert("wan".to_string(), 2);
        forwarding.zone_id_to_name.insert(1, "lan".to_string());
        forwarding.zone_id_to_name.insert(2, "wan".to_string());

        let (coordinator, _commands) = test_coordinator(forwarding);
        let sport: u16 = 41_090;
        let key = SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6("2001:db8::1".parse().expect("v6 src")),
            dst_ip: IpAddr::V6("64:ff9b::c633:6401".parse().expect("v6 dst")),
            src_port: sport,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let sid: u64 = (6u64 << 48) | 18_716;
        let nat64_with_port = NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            rewrite_src_port: Some(sport),
            nat64: true,
            ..NatDecision::default()
        };
        let nat64_portless = NatDecision {
            rewrite_src_port: None,
            ..nat64_with_port
        };

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session(test_synced_entry(key.clone(), nat64_with_port, 1, sid)),
            SyncedImportOutcome::Applied
        );
        let nat64_alloc = &coordinator.forwarding.nat64.prefixes[0].port_allocator;
        let nat64_flow = crate::nat::SourceNatFlowKey {
            protocol: key.protocol,
            src_ip: key.src_ip,
            dst_ip: nat64_with_port.rewrite_dst.expect("nat64 dst"),
            src_port: key.src_port,
            dst_port: key.dst_port,
            routing_scope: 0,
        };
        let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;
        assert_eq!(
            nat64_alloc.live_flow_count(),
            1,
            "premise: NAT64 SharedAuthority holds 1 live flow on port == key.src_port"
        );
        assert_eq!(
            nat64_alloc
                .debug_persistent_lease_for_flow(&nat64_flow, permit)
                .map(|l| l.active_flows),
            Some(1),
            "premise: NAT64 BIB lease has 1 active flow"
        );

        assert_eq!(
            coordinator
                .session_domain
                .upsert_synced_session(test_synced_entry(key.clone(), nat64_portless, 2, sid)),
            SyncedImportOutcome::Applied
        );
        assert_eq!(
            nat64_alloc.live_flow_count(),
            0,
            "#18714 MAJOR-1: NAT64 Some(src_port) -> None replacement MUST release previous NAT64 SharedAuthority live flow"
        );
        assert_eq!(
            nat64_alloc
                .debug_persistent_lease_for_flow(&nat64_flow, permit)
                .map(|l| l.active_flows),
            Some(0),
            "#18714 MAJOR-1: NAT64 BIB lease active_flows MUST drop to 0"
        );
    }
}

/// #18714 MINOR-1/MINOR-2/S3-F2: monotonic `tcp_close_class` preservation on
/// `None -> Some(key.src_port)` round-trip (and reset on actual PAT port change)
/// across `session_import`, `shared_ops::store::publish_shared_session`, and
/// `shared_ops::restamp::restamp_shared_close_classes`.
#[test]
fn tcp_close_class_preserved_on_round_trip_and_shared_ops_symmetry_18714() {
    use crate::session::{SharedClosePublication, TcpCloseClass};

    let mut forwarding = ForwardingState::default();
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "iface-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            interface_mode: true,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
    forwarding.zone_name_to_id.insert("lan".to_string(), 1);
    forwarding.zone_name_to_id.insert("wan".to_string(), 2);
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());

    let (coordinator, _commands) = test_coordinator(forwarding);
    let snat_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
    let sport: u16 = 47_111;
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: sport,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let sid: u64 = (6u64 << 48) | 18_717;
    let local_nat = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: None,
        ..NatDecision::default()
    };
    let round_trip_nat = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: Some(sport),
        ..NatDecision::default()
    };
    let pat_nat = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: Some(40_001),
        ..NatDecision::default()
    };

    // 1. Seed a closing forward row (`rewrite_src_port: None`, `Closing`).
    let mut closing_local = test_synced_entry(key.clone(), local_nat, 0, sid);
    closing_local.origin = SessionOrigin::ForwardFlow;
    closing_local.tcp_close_class = TcpCloseClass::Closing.to_wire();
    seed_shared_entry(&coordinator, &closing_local);
    set_rg1_inactive(&coordinator);

    // 2. Round-tripped `SyncImport` with `rewrite_src_port: Some(sport)` and
    //    open `tcp_close_class = 0` MUST preserve `Closing` through both
    //    `session_import.rs` AND `shared_ops::store::publish_shared_session`.
    let open_rt = test_synced_entry(key.clone(), round_trip_nat, 1, sid);
    assert_eq!(
        coordinator.session_domain.upsert_synced_session(open_rt.clone()),
        SyncedImportOutcome::Applied
    );
    let after_rt = coordinator
        .sessions
        .synced
        .get_cloned(&key)
        .expect("stored after round-trip");
    assert_eq!(
        after_rt.tcp_close_class,
        TcpCloseClass::Closing.to_wire(),
        "#18714: session_import must preserve monotonic tcp_close_class across None -> Some(src_port)"
    );

    // 3. Direct `publish_shared_session` (`store.rs::should_keep_previous_close_class`)
    //    preserves `Closing` on `Some(sport) -> None` forward publish too.
    let open_local = test_synced_entry(key.clone(), local_nat, 2, sid);
    seed_shared_entry(&coordinator, &open_local);
    assert_eq!(
        coordinator
            .sessions
            .synced
            .get_cloned(&key)
            .expect("after direct publish")
            .tcp_close_class,
        TcpCloseClass::Closing.to_wire(),
        "#18714 MINOR-2: store.rs should_keep_previous_close_class must preserve across forward semantic NAT"
    );

    // 4. `restamp_shared_close_classes` (`restamp.rs::raise_shared_close_class`)
    //    raises `Closing -> Reset` when local worker publishes `local_nat`
    //    against round-tripped `shared_sessions[key]` (`round_trip_nat`).
    seed_shared_entry(&coordinator, &open_rt);
    assert_eq!(
        coordinator
            .sessions
            .synced
            .get_cloned(&key)
            .expect("stored rt")
            .decision
            .nat
            .rewrite_src_port,
        Some(sport)
    );
    let raised = crate::afxdp::shared_ops::restamp_shared_close_classes(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &[SharedClosePublication {
            key: key.clone(),
            nat: local_nat,
            session_id: sid,
            close_class: TcpCloseClass::Reset.to_wire(),
            is_reverse: false,
        }],
    );
    assert!(raised >= 1, "#18714 MINOR-2: restamp must raise close class across forward semantic NAT");
    assert_eq!(
        coordinator
            .sessions
            .synced
            .get_cloned(&key)
            .expect("after restamp")
            .tcp_close_class,
        TcpCloseClass::Reset.to_wire()
    );

    // 5. Negative control: an actual PAT port change (`Some(40_001) != sport`)
    //    resets `tcp_close_class` cleanly to open (0).
    let open_pat = test_synced_entry(key.clone(), pat_nat, 3, sid);
    assert_eq!(
        coordinator.session_domain.upsert_synced_session(open_pat),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coordinator
            .sessions
            .synced
            .get_cloned(&key)
            .expect("after PAT replace")
            .tcp_close_class,
        0,
        "#18714 negative control: actual PAT port change must reset tcp_close_class"
    );

    // 6. Reverse-row symmetry control: reverse rows retain exact `NatDecision`
    //    equality in `store.rs` and `restamp.rs`.
    let rev_key = reverse_session_key(&key, round_trip_nat);
    let rev_nat_a = round_trip_nat.reverse(key.src_ip, key.dst_ip, key.src_port, key.dst_port);
    let rev_nat_b = local_nat.reverse(key.src_ip, key.dst_ip, key.src_port, key.dst_port);
    let mut rev_entry = test_synced_entry(rev_key.clone(), rev_nat_a, 1, sid);
    rev_entry.metadata.is_reverse = true;
    rev_entry.tcp_close_class = TcpCloseClass::Closing.to_wire();
    seed_shared_entry(&coordinator, &rev_entry);
    let raised_rev = crate::afxdp::shared_ops::restamp_shared_close_classes(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &[SharedClosePublication {
            key: rev_key.clone(),
            nat: rev_nat_b,
            session_id: sid,
            close_class: TcpCloseClass::Reset.to_wire(),
            is_reverse: true,
        }],
    );
    assert_eq!(
        raised_rev, 0,
        "#18714 MINOR-2: reverse rows must keep exact NatDecision equality in restamp"
    );
}
