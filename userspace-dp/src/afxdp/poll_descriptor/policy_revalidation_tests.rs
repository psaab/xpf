//! Tests for `policy_revalidation`, split into a sibling file by #11600 to
//! hold the parent under the 2000-LOC [REFACTOR] floor (the same `#[path]`
//! convention as `session_hit_authority_tests.rs`). Pins the #10038
//! TUN-origin discriminator and the #11075 route-change alarm edge.

use super::*;

/// #11075: the route-change alarm fires exactly when a generation step
/// lands with live sessions, rate-limited to one line per interval.
#[test]
fn route_change_alarm_edge_matrix_11075() {
    // Advance + live sessions + never alarmed -> fire.
    assert!(should_alarm_route_change(7, 8, 100, 0, 1_000));
    // Same generation -> silent.
    assert!(!should_alarm_route_change(8, 8, 100, 0, 1_000));
    // No live sessions -> silent.
    assert!(!should_alarm_route_change(7, 8, 0, 0, 1_000));
    // Within the interval -> silent.
    assert!(!should_alarm_route_change(
        7,
        8,
        100,
        1_000,
        1_000 + ROUTE_CHANGE_ALARM_INTERVAL_NS - 1
    ));
    // Past the interval -> fire again.
    assert!(should_alarm_route_change(
        7,
        8,
        100,
        1_000,
        1_000 + ROUTE_CHANGE_ALARM_INTERVAL_NS
    ));
}

fn marker_forward_10038() -> (SessionDecision, SessionMetadata, SessionOrigin) {
    (
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 400,
                tx_ifindex: 6,
                tunnel_endpoint_id: 1,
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
        },
        SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 5,
        egress_zone: 5,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        forward_ingress_vlan_id: None,
        nat_scope_ifindex: None, },
        SessionOrigin::TunOrigin,
    )
}

/// #10038: the discriminator truth table — positive provenance. ONLY
/// `TunOrigin` matches; every other origin (the full HA-synced family
/// included — a `SyncImport` is NEVER TUN-origin, however closely its
/// metadata aliases) fails, as does flipping any shape conjunct alone.
#[test]
fn tun_origin_forward_table_10038() {
    let (decision, metadata, origin) = marker_forward_10038();
    assert!(tun_origin_forward(&decision, &metadata, origin));
    // Every other origin fails — including the whole HA-synced family:
    // SyncImport (the legacy-transit alias — see the dedicated cell
    // below), SharedMaterialize, WorkerLocalImport, SharedPromote (TUN
    // never promotes, so a promoted entry is by definition not TUN),
    // ForwardFlow/ReverseFlow (MISS installs, the spoof-plant shape),
    // LocalMiss and the transient seeds.
    for origin in [
        SessionOrigin::SyncImport,
        SessionOrigin::SharedMaterialize,
        SessionOrigin::WorkerLocalImport,
        SessionOrigin::SharedPromote,
        SessionOrigin::ForwardFlow,
        SessionOrigin::ReverseFlow,
        SessionOrigin::LocalMiss,
        SessionOrigin::MissingNeighborSeed,
        SessionOrigin::FabricPuntSeed,
    ] {
        assert!(
            !tun_origin_forward(&decision, &metadata, origin),
            "{origin:?} must not match"
        );
    }
    // Each remaining conjunct flipped alone.
    let mut rev = metadata.clone();
    rev.is_reverse = true;
    assert!(!tun_origin_forward(&decision, &rev, origin));
    let mut ingress = metadata.clone();
    ingress.ingress_ifindex = 400;
    assert!(!tun_origin_forward(&decision, &ingress, origin));
    let mut untunneled = decision;
    untunneled.resolution.tunnel_endpoint_id = 0;
    assert!(!tun_origin_forward(&untunneled, &metadata, origin));
    let mut admitted = metadata.clone();
    admitted.policy_counter_idx = 1;
    assert!(!tun_origin_forward(&decision, &admitted, origin));
}

/// #10038: the exemption's companion lookup — local-first (a non-marker
/// local forward DECIDES, shadowing a shared marker), shared-only marker
/// exempts (the WG production shape), lone reverse fails closed, and a
/// degenerate self-inverse key fails closed.
#[test]
fn tun_origin_reverse_exempt_lookup_10038() {
    let nat = NatDecision::default();
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 123, 0, 1)),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 123, 0, 5)),
        src_port: 5001,
        dst_port: 5002,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let rev_key = crate::session::reverse_session_key(&fwd_key, nat);
    assert_ne!(fwd_key, rev_key);
    let (decision, metadata, _) = marker_forward_10038();
    let install_local =
        |sessions: &mut SessionTable, origin: SessionOrigin, ingress: u32, policy_idx: u32| {
            let mut meta = metadata.clone();
            meta.ingress_ifindex = ingress;
            meta.policy_counter_idx = policy_idx;
            assert!(
                sessions.install_with_protocol_with_origin(
                    fwd_key.clone(),
                    decision,
                    meta,
                    origin,
                    122_000_000_000,
                    17,
                    0,
                ),
                "local forward must install"
            );
        };
    let shared_entry = |origin: SessionOrigin| SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: fwd_key.clone(),
    decision,
    metadata: metadata.clone(),
    leak_incarnation: 0,
    origin,
    protocol: 17,
    tcp_flags: 0,
    generation: 0,
    session_id: 0,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, };
    let fresh_shared = || std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());

    // Local marker → exempt.
    let mut sessions = SessionTable::new();
    install_local(&mut sessions, SessionOrigin::TunOrigin, 0, 0);
    assert!(tun_origin_reverse_exempt(
        &sessions,
        &fresh_shared(),
        &rev_key,
        nat
    ));

    // Local non-marker + shared marker → DENY (local shadows shared).
    let mut sessions = SessionTable::new();
    install_local(&mut sessions, SessionOrigin::ForwardFlow, 400, 1);
    let shared = fresh_shared();
    shared
        .lock()
        .expect("shared map")
        .insert(fwd_key.clone(), shared_entry(SessionOrigin::TunOrigin));
    assert!(!tun_origin_reverse_exempt(
        &sessions, &shared, &rev_key, nat
    ));

    // Shared-only marker → exempt (WG production: the forward never
    // materializes locally).
    let sessions = SessionTable::new();
    let shared = fresh_shared();
    shared
        .lock()
        .expect("shared map")
        .insert(fwd_key.clone(), shared_entry(SessionOrigin::TunOrigin));
    assert!(tun_origin_reverse_exempt(&sessions, &shared, &rev_key, nat));

    // Shared-only non-marker → deny.
    let sessions = SessionTable::new();
    let shared = fresh_shared();
    shared
        .lock()
        .expect("shared map")
        .insert(fwd_key.clone(), shared_entry(SessionOrigin::ForwardFlow));
    assert!(!tun_origin_reverse_exempt(
        &sessions, &shared, &rev_key, nat
    ));

    // Lone reverse (no forward anywhere) → deny (fail-closed).
    let sessions = SessionTable::new();
    assert!(!tun_origin_reverse_exempt(
        &sessions,
        &fresh_shared(),
        &rev_key,
        nat
    ));

    // Degenerate self-inverse key (src==dst, ports equal) → deny.
    let loop_key = SessionKey {
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        src_port: 5,
        dst_port: 5,
        ..fwd_key.clone()
    };
    assert_eq!(
        crate::session::reverse_session_key(&loop_key, nat),
        loop_key
    );
    let sessions = SessionTable::new();
    assert!(!tun_origin_reverse_exempt(
        &sessions,
        &fresh_shared(),
        &loop_key,
        nat
    ));
}

/// #10522 Cell 3: an owner-arrival reverse LocalDelivery with a
/// TUN-origin forward companion is exempt from the two NEW-session gates.
/// That exemption is an explicit per-packet proof and keeps the trusted
/// outlet positive control intact.
#[test]
fn tun_origin_reverse_exempt_gate_proof_selects_trusted_10522() {
    let nat = NatDecision::default();
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 123, 0, 1)),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 123, 0, 5)),
        src_port: 5001,
        dst_port: 5002,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let rev_key = crate::session::reverse_session_key(&fwd_key, nat);
    let (decision, metadata, _) = marker_forward_10038();
    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin(
        fwd_key,
        decision,
        metadata,
        SessionOrigin::TunOrigin,
        122_000_000_000,
        17,
        0,
    ));
    let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let gate_proof = tun_origin_reverse_exempt(&sessions, &shared, &rev_key, nat);
    assert!(gate_proof, "owner-arrival TUN-origin reply must be exempt");
    assert!(
        crate::afxdp::tx::dispatch::reinject_host_authorized(
            ForwardingDisposition::LocalDelivery,
            gate_proof,
        ),
        "the exemption proof must preserve the trusted LocalDelivery outlet",
    );
}

/// Parent-review item 5: the legacy-HA-transit alias is closed. A
/// legacy-peer's transit import — `SyncImport`, tunnel egress, folded
/// zero ingress, zeroed counter (`session_sync.rs` defaults missing
/// fields to 0), even a PRESERVED admitting PolicyID (per
/// `sync_gen_guard_test.go`) — satisfies every shape conjunct yet must
/// NOT match: only positive `TunOrigin` provenance matches. Pinned at
/// both the predicate and the exemption-lookup level.
#[test]
fn tun_origin_legacy_ha_transit_import_does_not_match_10038() {
    let (decision, mut metadata, _) = marker_forward_10038();
    // The legacy import shape: admitting PolicyID preserved, counter
    // zeroed by wire truncation.
    metadata.policy_id = 41;
    assert!(
        !tun_origin_forward(&decision, &metadata, SessionOrigin::SyncImport),
        "a legacy transit import must not match, PolicyID or not"
    );
    // And through the exemption lookup: a shared SyncImport alias-shape
    // forward must not exempt its reverse.
    let nat = NatDecision::default();
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 123, 0, 1)),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 123, 0, 5)),
        src_port: 5001,
        dst_port: 5002,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let rev_key = crate::session::reverse_session_key(&fwd_key, nat);
    let sessions = SessionTable::new();
    let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    shared.lock().expect("shared map").insert(
        fwd_key.clone(),
        SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: fwd_key.clone(),
        decision,
        metadata,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: 17,
        tcp_flags: 0,
        generation: 0,
        session_id: 0,
        tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
        source_nat_static: None, },
    );
    assert!(
        !tun_origin_reverse_exempt(&sessions, &shared, &rev_key, nat),
        "a legacy alias-shape forward must not exempt"
    );
    // Provenance lifecycle: local (never peer-synced, never promoted),
    // preserved across materialize/replica (else the first HIT would
    // re-tag the marker away).
    assert!(SessionOrigin::TunOrigin.is_local_tun_origin());
    assert!(!SessionOrigin::TunOrigin.is_peer_synced());
    assert!(!SessionOrigin::TunOrigin.is_promotable_synced());
    assert_eq!(
        SessionOrigin::TunOrigin.materialized_shared_hit_origin(),
        SessionOrigin::TunOrigin
    );
    assert_eq!(
        SessionOrigin::TunOrigin.worker_replica_origin(),
        SessionOrigin::TunOrigin
    );
}

fn gate_current_base_10507() -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 24,
        tx_ifindex: 24,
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

/// #10507 rule-4 mapping pin: only would-forward WITH a valid egress
/// is LocalForwarding; would-forward WITHOUT egress is NoEgress
/// (fail-closed), never NonLocal (which would coast/retain). All
/// other dispositions map NonLocal via the wildcard arm.
#[test]
fn gate_current_splits_noegress_from_nonlocal_10507() {
    assert_eq!(
        policy_gate_current_for_resolution(gate_current_base_10507()),
        PolicyGateCurrent::LocalForwarding
    );
    let mut noegress = gate_current_base_10507();
    noegress.egress_ifindex = 0;
    noegress.tx_ifindex = 0;
    assert_eq!(
        policy_gate_current_for_resolution(noegress),
        PolicyGateCurrent::LocalForwardingNoEgress,
        "would-forward without egress is rule-4 fail-closed, never NonLocal"
    );
    let mut missing = gate_current_base_10507();
    missing.disposition = ForwardingDisposition::MissingNeighbor;
    assert_eq!(
        policy_gate_current_for_resolution(missing),
        PolicyGateCurrent::LocalForwarding
    );
    let mut missing_noegress = gate_current_base_10507();
    missing_noegress.disposition = ForwardingDisposition::MissingNeighbor;
    missing_noegress.egress_ifindex = 0;
    assert_eq!(
        policy_gate_current_for_resolution(missing_noegress),
        PolicyGateCurrent::LocalForwardingNoEgress
    );
    for disposition in [
        ForwardingDisposition::FabricRedirect,
        ForwardingDisposition::NoRoute,
        ForwardingDisposition::HAInactive,
        ForwardingDisposition::TableUnavailable,
        ForwardingDisposition::LocalDelivery,
        ForwardingDisposition::PolicyDenied,
        ForwardingDisposition::DiscardRoute,
        ForwardingDisposition::NextTableUnsupported,
    ] {
        let mut nonlocal = gate_current_base_10507();
        nonlocal.disposition = disposition;
        nonlocal.egress_ifindex = 0;
        assert_eq!(
            policy_gate_current_for_resolution(nonlocal),
            PolicyGateCurrent::NonLocal,
            "non-local dispositions stay NonLocal even with egress 0 (#9513 retention)"
        );
    }
}

fn imported_snat_forwarding(with_static: bool) -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.ifindex_to_config_name.insert(21, "ge-0/0/0.0".to_string());
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    forwarding.egress.insert(
        12,
        EgressInterface {
            bind_ifindex: 12,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some("203.0.113.254".parse().expect("egress IPv4")),
            primary_v6: None,
        },
    );
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "pool-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        }]);
    if with_static {
        forwarding.static_nat = crate::nat::StaticNatTable::from_snapshots(
            &[crate::protocol::StaticNATRuleSnapshot {
                name: "static-snat".to_string(),
                from_zone: "wan".to_string(),
                external_ip: "203.0.113.10".to_string(),
                internal_ip: "10.0.0.1".to_string(),
                match_destination_port: 45_000,
                mapped_port: 45_000,
                ..Default::default()
            }],
            &crate::nat::NatCounterStore::default(),
        );
    }
    forwarding
}

fn imported_snat_worker_forwarding(with_static: bool) -> ForwardingState {
    let mut forwarding = imported_snat_forwarding(with_static);
    forwarding.egress.insert(
        13,
        EgressInterface {
            bind_ifindex: 13,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: 2,
            redundancy_group: 2,
            primary_v4: Some("203.0.113.254".parse().expect("local egress IPv4")),
            primary_v6: None,
        },
    );
    let next_hop = Ipv4Addr::new(192, 0, 2, 1);
    forwarding.routes_v4.insert(
        "inet.0".to_string(),
        vec![RouteEntryV4 {
            prefix: PrefixV4::from_net(
                Ipv4Net::new(Ipv4Addr::new(198, 51, 100, 0), 24)
                    .expect("local egress route prefix"),
            ),
            next_hops: vec![RouteNextHopV4 {
                next_hop: Some(next_hop),
                ifindex: 13,
                logical_interface_id: 0,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 0,
            mtu: 1500,
            rule_priority: 0,
        }],
    );
    forwarding.neighbors.insert(
        (13, IpAddr::V4(next_hop)),
        NeighborEntry {
            mac: [0x02, 0, 0, 0, 0, 13],
        },
    );
    forwarding
}

fn imported_snat_request(
    source_nat_provenance: u8,
    fabric_ingress: bool,
) -> crate::protocol::SessionSyncRequest {
    serde_json::from_value(serde_json::json!({
        "operation": "upsert",
        "addr_family": libc::AF_INET,
        "protocol": 6,
        "src_ip": "10.0.0.1",
        "dst_ip": "198.51.100.1",
        "src_port": 45000,
        "dst_port": 443,
        "ingress_zone_id": 1,
        "egress_zone_id": 2,
        "fabric_ingress": fabric_ingress,
        "owner_rg_id": 1,
        "egress_ifindex": 12,
        "tx_ifindex": 12,
        "neighbor_mac": "00:11:22:33:44:55",
        "nat_src_ip": "203.0.113.10",
        "nat_src_port": 45000,
        "session_id": 12_187_001,
        "source_nat_provenance": source_nat_provenance,
        "nat_scope_ifindex": 21
    }))
    .expect("HA session-sync wire request")
}

#[test]
fn ha_imported_static_snat_survives_first_hit_12187() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(2, true),
        &zones,
        0,
    )
    .expect("static SNAT session imports from HA wire");
    let key = synced.key.clone();
    let decision = synced.decision.clone();
    let metadata = synced.metadata.clone();
    let origin = synced.origin;
    let source_nat_static = synced.source_nat_static;
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(synced.into_session_install(1), false));

    assert!(
        source_nat_revocation_on_session_hit(
            &imported_snat_forwarding(true),
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_none(),
        "an imported static SNAT must survive its first hit with unchanged config"
    );
}

#[test]
fn ha_imported_dynamic_snat_survives_then_static_collision_revokes_12187() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    let key = synced.key.clone();
    let decision = synced.decision.clone();
    let metadata = synced.metadata.clone();
    let origin = synced.origin;
    let source_nat_static = synced.source_nat_static;
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(synced.into_session_install(1), false));

    assert!(
        source_nat_revocation_on_session_hit(
            &imported_snat_forwarding(false),
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_none(),
        "an imported dynamic SNAT must survive its first hit with unchanged config"
    );

    sessions.set_forwarding_revalidation_gen(2, 2);
    assert!(
        source_nat_revocation_on_session_hit(
            &imported_snat_forwarding(true),
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_some(),
        "a later same-tuple static SNAT must not launder the imported dynamic allocation"
    );
}

#[test]
fn ha_imported_transient_dynamic_snat_uses_wire_provenance_12187() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    assert!(synced.metadata.fabric_ingress);
    let key = synced.key.clone();
    let translated_key = crate::session::forward_wire_key(&key, synced.decision.nat);
    let alias = crate::afxdp::tests_support::imported_forward_wire_alias(&synced);
    let flow = SessionFlow {
        src_ip: translated_key.src_ip,
        dst_ip: translated_key.dst_ip,
        forward_key: translated_key.clone(),
    };
    let mut sessions = SessionTable::new();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    crate::afxdp::publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &synced,
    );
    crate::afxdp::publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &alias,
    );
    let forwarding = imported_snat_forwarding(false);
    let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    let peer_worker_commands = Vec::new();
    let resolved = crate::afxdp::session_glue::resolve_flow_session_decision(
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(1_000_000, 1),
        },
        &forwarding,
        &BTreeMap::new(),
        &dynamic_neighbors,
        &flow,
        libc::IPPROTO_TCP as u8,
        0x18,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("translated shared alias resolves on the inactive peer");

    assert_eq!(resolved.key, translated_key);
    assert_eq!(resolved.session_id, synced.session_id);
    assert_eq!(
        resolved.source_nat_validation_key.as_ref(),
        Some(&key),
        "the alias must recover its original tuple through the matching HA session identity"
    );
    assert!(
        shared_sessions
            .lock()
            .expect("shared sessions")
            .get(&translated_key)
            .is_none(),
        "transient resolution must purge the translated alias"
    );
    assert!(sessions.lookup(&translated_key, 1_000_000, 0x18).is_none());

    assert!(
        source_nat_revocation_on_session_hit(
            &forwarding,
            &mut sessions,
            &resolved.key,
            &resolved.metadata,
            resolved.decision,
            &flow,
            resolved.origin,
            resolved.source_nat_static,
            resolved.source_nat_validation_key.as_ref(),
            1_000_000_000,
            None,
        )
        .is_none(),
        "transient imported dynamic SNAT must survive its unchanged first hit"
    );
    assert!(
        source_nat_revocation_on_session_hit(
            &imported_snat_forwarding(true),
            &mut sessions,
            &resolved.key,
            &resolved.metadata,
            resolved.decision,
            &flow,
            resolved.origin,
            resolved.source_nat_static,
            resolved.source_nat_validation_key.as_ref(),
            1_000_000_000,
            None,
        )
        .is_some(),
        "transient dynamic provenance must still reject a later static collision"
    );
    let mut collision = synced.clone();
    collision.key.src_ip = "10.0.0.2".parse().expect("colliding source IPv4");
    collision.session_id = 12_187_002;
    assert_eq!(
        crate::session::forward_wire_key(&collision.key, collision.decision.nat),
        translated_key,
        "the second original tuple must collide at the translated wire key"
    );
    crate::afxdp::publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &collision,
    );
    crate::afxdp::publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &alias,
    );
    assert_eq!(
        shared_forward_wire_sessions
            .lock()
            .expect("shared forward-wire sessions")
            .get(&translated_key)
            .expect("colliding shared wire key")
            .session_id,
        collision.session_id
    );
    let mut collision_forwarding = imported_snat_forwarding(false);
    collision_forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "pool-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.0.2/32".to_string()],
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        }]);
    let collision_resolved = crate::afxdp::session_glue::resolve_flow_session_decision(
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(1_000_000, 1),
        },
        &collision_forwarding,
        &BTreeMap::new(),
        &dynamic_neighbors,
        &flow,
        libc::IPPROTO_TCP as u8,
        0x18,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("translated alias resolves despite a shared wire-key collision");
    assert!(
        collision_resolved.source_nat_validation_key.is_none(),
        "a colliding original row with another session ID must not authorize this alias"
    );
    assert!(
        source_nat_revocation_on_session_hit(
            &collision_forwarding,
            &mut sessions,
            &collision_resolved.key,
            &collision_resolved.metadata,
            collision_resolved.decision,
            &flow,
            collision_resolved.origin,
            collision_resolved.source_nat_static,
            collision_resolved.source_nat_validation_key.as_ref(),
            1_000_000_000,
            None,
        )
        .is_some(),
        "ambiguous original-tuple identity must fail closed, not borrow another flow's rule"
    );
    assert_eq!(
        sessions.len(),
        0,
        "sessionless SNAT revalidation must not claim the peer's session"
    );
}

#[test]
fn ha_imported_transient_dynamic_snat_keeps_canonical_worker_entry_12187() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let mut request = imported_snat_request(1, false);
    request.next_hop = "192.0.2.254".to_string();
    let synced = crate::server::helpers::build_synced_session_entry(&request, &zones, 0)
        .expect("dynamic SNAT session imports from non-fabric HA wire");
    let key = synced.key.clone();
    let translated_key = crate::session::forward_wire_key(&key, synced.decision.nat);
    let alias = crate::afxdp::tests_support::imported_forward_wire_alias(&synced);
    let flow = SessionFlow {
        src_ip: translated_key.src_ip,
        dst_ip: translated_key.dst_ip,
        forward_key: translated_key.clone(),
    };
    let forwarding = imported_snat_worker_forwarding(false);
    let mut coordinator = crate::afxdp::Coordinator::new();
    coordinator.set_forwarding_for_test(forwarding.clone());
    let worker_commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        3,
        crate::afxdp::WorkerRuntimeRecord::for_test(crate::afxdp::WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
            commands: worker_commands.clone(),
            session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
            cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
        }),
        None,
    );
    assert_eq!(
        coordinator.upsert_synced_session(synced.clone()),
        crate::afxdp::SyncedImportOutcome::Applied
    );
    assert_eq!(
        coordinator.upsert_synced_session(alias),
        // #18531: the alias of a held canonical row is refused under its own
        // reason (it used to fail the reservation, `RejectedReserve`).
        crate::afxdp::SyncedImportOutcome::RejectedSupersededAlias,
        "the translated alias is refused after the canonical Go-order import"
    );

    let shared = &coordinator.sessions;
    let mut sessions = SessionTable::new();
    let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    // #18792 (P1): import publishes to shared authority without eager worker
    // fan-out; enqueue the canonical shared row to exercise worker-local
    // canonical preservation under translated lookup.
    assert!(
        worker_commands.lock().expect("worker commands").is_empty(),
        "#18792: synced import must not eagerly fan out UpsertSynced"
    );
    if let Some(canonical_shared) = shared.synced.get_cloned(&key) {
        worker_commands
            .lock()
            .expect("worker commands")
            .push_back(crate::afxdp::WorkerCommand::UpsertSynced(canonical_shared));
    }
    crate::afxdp::session_glue::apply_worker_commands(
        &worker_commands,
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &BTreeMap::new(),
        &dynamic_neighbors,
        3,
        &mut VecDeque::new(),
    );
    let (local_decision, local_metadata, local_origin) = sessions
        .entry_with_origin(&key)
        .expect("real coordinator import reaches the worker under the canonical key");
    assert_eq!(local_decision.resolution.egress_ifindex, 13);
    assert_eq!(local_metadata.owner_rg_id, 2);
    assert!(local_origin.is_peer_synced());
    assert_eq!(sessions.session_id_for(&key), synced.session_id);

    let peer_worker_commands = Vec::new();
    let now_ns = crate::afxdp::monotonic_nanos();
    let mut resolved = None;
    for _ in 0..3 {
        let hit = crate::afxdp::session_glue::resolve_flow_session_decision(
            &mut sessions,
            crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
            SharedSessionRefs {
                sessions: &shared.synced,
                nat_sessions: &shared.nat,
                forward_wire_sessions: &shared.forward_wire,
                owner_rg_indexes: &shared.owner_rg_indexes,
                peer_worker_commands: &peer_worker_commands,
                worker_commands_by_id: empty_worker_commands_by_id(),
                conntrack: ConntrackFds { v4: -1, v6: -1 },
                tick: Tick::from_ns(now_ns),
            },
            &forwarding,
            &BTreeMap::new(),
            &dynamic_neighbors,
            &flow,
            libc::IPPROTO_TCP as u8,
            0x18,
            0,
            0,
            false,
            false,
            0,
            3,
            crate::afxdp::session_glue::SessionHitVerdict::Owner,
        )
        .expect("translated worker lookup resolves to the canonical import");
        assert_eq!(hit.key, key);
        assert_eq!(hit.session_id, synced.session_id);
        assert_eq!(hit.decision.resolution.egress_ifindex, 13);
        assert_eq!(hit.metadata.owner_rg_id, 2);
        assert!(
            sessions.entry_with_origin(&key).is_some(),
            "a translated hit must not purge the canonical worker session"
        );
        assert!(
            shared
                .synced
                .lock()
                .expect("shared sessions")
                .contains_key(&key),
            "the canonical coordinator row remains authoritative"
        );
        assert!(
            source_nat_revocation_on_session_hit(
                &forwarding,
                &mut sessions,
                &hit.key,
                &hit.metadata,
                hit.decision,
                &flow,
                hit.origin,
                hit.source_nat_static,
                hit.source_nat_validation_key.as_ref(),
                1_000_000_000,
                None,
        )
            .is_none(),
            "unchanged dynamic SNAT survives each translated hit"
        );
        resolved = Some(hit);
    }
    let resolved = resolved.expect("three translated hits were resolved");
    assert!(
        source_nat_revocation_on_session_hit(
            &imported_snat_worker_forwarding(true),
            &mut sessions,
            &resolved.key,
            &resolved.metadata,
            resolved.decision,
            &flow,
            resolved.origin,
            resolved.source_nat_static,
            resolved.source_nat_validation_key.as_ref(),
            1_000_000_000,
            None,
        )
        .is_some(),
        "a later same-tuple static SNAT still revokes the imported dynamic allocation"
    );
    // #18531 (review N4): the arrival link decides. The hit above arrived
    // DIRECTLY on a node whose egress RG is inactive (empty HA state): its
    // stored line is judged and the collision revokes here. The same hit
    // arriving on the fabric link is the peer's redirect, and its live
    // HAInactive stands in, so the judgment is declined: the egress owner
    // judges the collision and its Close removes this copy.
    assert_eq!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::HAInactive,
        "fixture: the live decision on this non-owner is HAInactive"
    );
    assert!(
        source_nat_revocation_on_session_hit_with_ingress(
            &imported_snat_worker_forwarding(true),
            &mut sessions,
            &resolved.key,
            &resolved.metadata,
            resolved.metadata.ingress_ifindex,
            resolved.metadata.ingress_vlan_id,
            resolved.decision,
            &flow,
            resolved.origin,
            resolved.source_nat_static,
            resolved.source_nat_validation_key.as_ref(),
            1_000_000_000,
            None,
            true,
            None,
            None,
        )
        .is_none(),
        "the same collision arriving on the fabric link is declined, not revoked"
    );
}

#[test]
fn ha_imported_transient_dynamic_snat_local_alias_keeps_shared_canonical_12187() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let mut request = imported_snat_request(1, false);
    request.next_hop = "192.0.2.254".to_string();
    let synced = crate::server::helpers::build_synced_session_entry(&request, &zones, 0)
        .expect("dynamic SNAT session imports from non-fabric HA wire");
    assert!(!synced.metadata.fabric_ingress);
    let key = synced.key.clone();
    let translated_key = crate::session::forward_wire_key(&key, synced.decision.nat);
    let alias = crate::afxdp::tests_support::imported_forward_wire_alias(&synced);
    let flow = SessionFlow {
        src_ip: translated_key.src_ip,
        dst_ip: translated_key.dst_ip,
        forward_key: translated_key.clone(),
    };
    let forwarding = imported_snat_worker_forwarding(false);
    let mut coordinator = crate::afxdp::Coordinator::new();
    coordinator.set_forwarding_for_test(forwarding.clone());
    let worker_commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        3,
        crate::afxdp::WorkerRuntimeRecord::for_test(crate::afxdp::WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
            commands: worker_commands.clone(),
            session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
            cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
        }),
        None,
    );
    assert_eq!(
        coordinator.upsert_synced_session(synced.clone()),
        crate::afxdp::SyncedImportOutcome::Applied
    );

    let shared = &coordinator.sessions;
    let mut sessions = SessionTable::new();
    let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    // #18792 (P1): import publishes to shared authority without eager worker
    // fan-out; enqueue the canonical shared row to exercise worker-local
    // canonical preservation under translated lookup.
    assert!(
        worker_commands.lock().expect("worker commands").is_empty(),
        "#18792: synced import must not eagerly fan out UpsertSynced"
    );
    if let Some(canonical_shared) = shared.synced.get_cloned(&key) {
        worker_commands
            .lock()
            .expect("worker commands")
            .push_back(crate::afxdp::WorkerCommand::UpsertSynced(canonical_shared));
    }
    crate::afxdp::session_glue::apply_worker_commands(
        &worker_commands,
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &BTreeMap::new(),
        &dynamic_neighbors,
        3,
        &mut VecDeque::new(),
    );
    assert!(sessions.entry_with_origin(&key).is_some());
    worker_commands
        .lock()
        .expect("worker commands")
        .push_back(crate::afxdp::WorkerCommand::UpsertSynced(alias));
    crate::afxdp::session_glue::apply_worker_commands(
        &worker_commands,
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &BTreeMap::new(),
        &dynamic_neighbors,
        3,
        &mut VecDeque::new(),
    );
    assert!(
        sessions.entry_with_origin(&translated_key).is_some(),
        "the translated alias is installed on the worker"
    );
    assert_eq!(sessions.session_id_for(&translated_key), synced.session_id);

    let peer_worker_commands = Vec::new();
    let now_ns = crate::afxdp::monotonic_nanos();
    let hit = crate::afxdp::session_glue::resolve_flow_session_decision(
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared.synced,
            nat_sessions: &shared.nat,
            forward_wire_sessions: &shared.forward_wire,
            owner_rg_indexes: &shared.owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_ns(now_ns),
        },
        &forwarding,
        &BTreeMap::new(),
        &dynamic_neighbors,
        &flow,
        libc::IPPROTO_TCP as u8,
        0x18,
        0,
        0,
        false,
        false,
        0,
        3,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("translated local alias resolves against the shared canonical import");
    assert_eq!(hit.key, translated_key);
    assert_eq!(hit.session_id, synced.session_id);
    assert_eq!(
        hit.source_nat_validation_key.as_ref(),
        Some(&key),
        "the local alias must recover the original tuple using its pre-purge session ID"
    );
    assert!(
        sessions.entry_with_origin(&translated_key).is_none(),
        "the transient local alias is purged"
    );
    assert!(
        sessions.entry_with_origin(&key).is_some(),
        "purging the local alias leaves the canonical worker session"
    );
    assert!(
        shared
            .synced
            .lock()
            .expect("shared sessions")
            .contains_key(&key),
        "the shared canonical row remains authoritative"
    );
    assert!(
        !shared
            .synced
            .lock()
            .expect("shared sessions")
            .contains_key(&translated_key),
        "the worker-local alias is not installed in shared authority"
    );
    assert!(
        source_nat_revocation_on_session_hit(
            &forwarding,
            &mut sessions,
            &hit.key,
            &hit.metadata,
            hit.decision,
            &flow,
            hit.origin,
            hit.source_nat_static,
            hit.source_nat_validation_key.as_ref(),
            1_000_000_000,
            None,
        )
        .is_none(),
        "the local alias's unchanged dynamic SNAT survives sessionless revalidation"
    );
}

#[test]
fn ha_transient_snat_unknown_session_identity_fails_closed_12187() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let mut unknown = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    unknown.session_id = 0;
    let wire_key = crate::session::forward_wire_key(&unknown.key, unknown.decision.nat);
    let mut known = unknown.clone();
    known.session_id = 12_187_001;
    let known_shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::from_iter([(
        wire_key.clone(),
        known.clone(),
    )])));
    assert_eq!(
        crate::afxdp::shared_ops::shared_source_nat_original_key(
            &known_shared_forward_wire_sessions,
            &wire_key,
            &wire_key,
            known.decision,
            &known.metadata,
            known.origin,
            known.source_nat_static,
            known.session_id,
        ),
        Some(known.key.clone())
    );
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::from_iter([(
        wire_key.clone(),
        unknown.clone(),
    )])));

    assert!(
        crate::afxdp::shared_ops::shared_source_nat_original_key(
            &shared_forward_wire_sessions,
            &wire_key,
            &wire_key,
            unknown.decision,
            &unknown.metadata,
            unknown.origin,
            unknown.source_nat_static,
            12_187_001,
        )
        .is_none(),
        "an unknown shared candidate identity cannot authorize source-NAT provenance"
    );
}

/// #12191: the real stale-zone-policy PERMIT edge must refresh the stored
/// conntrack AppID, not merely the RT_FLOW label resolved from the live catalog.
#[test]
fn permitted_stale_hit_restamps_conntrack_app_id_12191() {
    use crate::AppCatalogEntry;
    use crate::policy::AppCatalog;

    const PROTO_TCP: u8 = 6;
    const APP_A: u16 = 11;
    const APP_B: u16 = 22;
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3)),
        dst_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)),
        src_port: 40000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                172, 16, 80, 1,
            ))),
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
    };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: crate::test_zone_ids::TEST_LAN_ZONE_ID,
    egress_zone: crate::test_zone_ids::TEST_WAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 24,
    ingress_vlan_id: 0,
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
    forward_ingress_vlan_id: None,
    nat_scope_ifindex: None, };

    let mut snapshot = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snapshot.policies[0].from_zone = "lan".to_string();
    let mut forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snapshot);
    let catalog_gen1 = AppCatalog::from_snapshot(&[AppCatalogEntry {
        app_id: APP_A,
        protocol: PROTO_TCP,
        dst_port_low: 443,
        dst_port_high: 443,
        src_port_low: 0,
        src_port_high: 0,
    }]);
    let catalog_gen2 = AppCatalog::from_snapshot(&[
        AppCatalogEntry {
            app_id: APP_A,
            protocol: PROTO_TCP,
            dst_port_low: 8443,
            dst_port_high: 8443,
            src_port_low: 0,
            src_port_high: 0,
        },
        AppCatalogEntry {
            app_id: APP_B,
            protocol: PROTO_TCP,
            dst_port_low: 443,
            dst_port_high: 443,
            src_port_low: 0,
            src_port_high: 0,
        },
    ]);
    forwarding.app_catalog = catalog_gen2;

    let mut sessions = SessionTable::new();
    sessions.set_app_id_catalog_epoch(catalog_gen1.epoch());
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        metadata.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000_000,
        PROTO_TCP,
        0x02,
    ));
    sessions.set_policy_revalidation_gen(2);
    sessions.set_app_id_catalog_epoch(forwarding.app_catalog.epoch());
    let session_id = sessions.session_id_for(&key);
    assert_ne!(session_id, 0);
    let timeout_secs = sessions.timeout_secs_for(&key);

    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            &key,
            decision,
            &metadata,
            0,
            catalog_gen1.lookup_admitted(
                key.protocol,
                key.src_port,
                key.dst_port,
                metadata.is_reverse,
                decision.nat.rewrite_dst_port,
            ),
            session_id,
            timeout_secs,
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    let before = crate::afxdp::bpf_map::conntrack_row_for_test(&key)
        .expect("create must publish the initial AppID row");
    assert_eq!(before.app_id, APP_A);
    assert_eq!(before.session_id, session_id);
    assert!(matches!(
        sessions.policy_revalidation_target(&key),
        PolicyRevalidationTarget::Stale(_)
    ));

    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let meta = crate::afxdp::tests_support::txn_meta_v4(24, 0x10, 54);
    let revocation = revalidate_zone_policy_on_session_hit(
        &forwarding,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        &mut sessions,
        &key,
        &metadata,
        decision,
        Some(&flow),
        meta,
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        1_100_000_000,
        1,
        24,
        0,
        SessionOrigin::ForwardFlow,
        None,
    );
    assert!(
        revocation.is_none(),
        "the configured lan -> wan permit must keep the live session"
    );
    assert_eq!(
        sessions.policy_revalidation_target(&key),
        PolicyRevalidationTarget::Fresh,
        "the permit must stamp the stale session current"
    );
    let after = crate::afxdp::bpf_map::conntrack_row_for_test(&key)
        .expect("permitted revalidation must leave the row present");
    assert_eq!(
        after.app_id, APP_B,
        "the stale-hit permit must re-stamp the stored label from the live catalog"
    );
    assert_eq!(
        after.session_id, session_id,
        "label refresh must preserve the stable session identity"
    );
    // A current but non-live authorization can force a cold walk. It must not
    // refresh the conntrack label: only stale-generation permits do so.
    sessions.mark_policy_revalidated(&key, PolicyRevalidationKind::RecordedEgress);
    forwarding.app_catalog = AppCatalog::from_snapshot(&[AppCatalogEntry {
        app_id: 33,
        protocol: PROTO_TCP,
        dst_port_low: 443,
        dst_port_high: 443,
        src_port_low: 0,
        src_port_high: 0,
    }]);
    let forced_fresh_revocation = revalidate_zone_policy_on_session_hit(
        &forwarding,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        &mut sessions,
        &key,
        &metadata,
        decision,
        Some(&flow),
        crate::afxdp::tests_support::txn_meta_v4(24, 0x10, 54),
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        1_200_000_000,
        1,
        24,
        0,
        SessionOrigin::ForwardFlow,
        None,
    );
    assert!(
        forced_fresh_revocation.is_none(),
        "a Fresh-forced permit keeps the session"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&key)
            .expect("Fresh-forced revalidation preserves the row")
            .app_id,
        APP_B,
        "Fresh-forced revalidation must not restamp the label"
    );
}

/// #12191: reverse IPv6 hits restamp the worker-published forward row, not a
/// reverse companion row (worker installs publish forward conntrack only).
#[test]
fn reverse_stale_hit_restamps_forward_ipv6_conntrack_row_12191() {
    use crate::AppCatalogEntry;
    use crate::policy::AppCatalog;

    const PROTO_TCP: u8 = 6;
    const APP_A: u16 = 11;
    const APP_B: u16 = 22;
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: "2001:db8:1::10".parse().unwrap(),
        dst_ip: "2001:db8:2::20".parse().unwrap(),
        src_port: 40_000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some("2001:db8:2::1".parse().unwrap()),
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
    };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: crate::test_zone_ids::TEST_LAN_ZONE_ID,
    egress_zone: crate::test_zone_ids::TEST_WAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 24,
    ingress_vlan_id: 0,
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
    forward_ingress_vlan_id: None,
    nat_scope_ifindex: None, };
    let mut reverse_metadata = metadata.clone();
    reverse_metadata.is_reverse = true;
    let reverse_decision = decision;
    let reverse_key = crate::session::reverse_session_key(&fwd_key, decision.nat);
    let catalog1 = AppCatalog::from_snapshot(&[AppCatalogEntry {
        app_id: APP_A,
        protocol: PROTO_TCP,
        dst_port_low: 443,
        dst_port_high: 443,
        src_port_low: 0,
        src_port_high: 0,
    }]);
    let catalog2 = AppCatalog::from_snapshot(&[AppCatalogEntry {
        app_id: APP_B,
        protocol: PROTO_TCP,
        dst_port_low: 443,
        dst_port_high: 443,
        src_port_low: 0,
        src_port_high: 0,
    }]);
    let mut snapshot = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snapshot.policies[0].from_zone = "lan".to_string();
    let mut forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snapshot);
    forwarding.app_catalog = catalog2;

    let mut sessions = SessionTable::new();
    sessions.set_app_id_catalog_epoch(catalog1.epoch());
    sessions.set_policy_revalidation_gen(1);
    assert!(sessions.install_with_protocol_with_origin(
        fwd_key.clone(),
        decision,
        metadata.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000_000,
        PROTO_TCP,
        0x02,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        reverse_key.clone(),
        reverse_decision,
        reverse_metadata.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000_000,
        PROTO_TCP,
        0x10,
    ));
    sessions.mark_policy_revalidated(&fwd_key, PolicyRevalidationKind::LiveEgress);
    sessions.set_policy_revalidation_gen(2);
    sessions.set_app_id_catalog_epoch(forwarding.app_catalog.epoch());
    let session_id = sessions.session_id_for(&fwd_key);
    let timeout_secs = sessions.timeout_secs_for(&fwd_key);
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            -1,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            &fwd_key,
            decision,
            &metadata,
            0,
            catalog1.lookup_admitted(
                fwd_key.protocol,
                fwd_key.src_port,
                fwd_key.dst_port,
                false,
                decision.nat.rewrite_dst_port,
            ),
            session_id,
            timeout_secs,
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&fwd_key)
            .expect("the test publishes the forward v6 row")
            .app_id,
        APP_A
    );
    assert!(matches!(
        sessions.policy_revalidation_target(&reverse_key),
        PolicyRevalidationTarget::Stale(_)
    ));
    let flow = SessionFlow {
        src_ip: fwd_key.src_ip,
        dst_ip: fwd_key.dst_ip,
        forward_key: fwd_key.clone(),
    };
    let revocation = revalidate_zone_policy_on_session_hit(
        &forwarding,
        -1,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        &mut sessions,
        &reverse_key,
        &reverse_metadata,
        reverse_decision,
        Some(&flow),
        crate::afxdp::tests_support::txn_meta_v4(24, 0x10, 54),
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        1_100_000_000,
        1,
        24,
        0,
        SessionOrigin::ReverseFlow,
        None,
    );
    assert!(
        revocation.is_none(),
        "the forward companion's current lan -> wan policy permits"
    );
    let after = crate::afxdp::bpf_map::conntrack_row_for_test(&fwd_key)
        .expect("reverse evidence must update the forward v6 row");
    assert_eq!(after.app_id, APP_B);
    assert_eq!(after.session_id, session_id);
}

fn app_id_revalidation_decision(nat: NatDecision) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some("172.16.80.1".parse().expect("next hop")),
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
    }
}

fn app_id_revalidation_metadata(is_reverse: bool) -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: crate::test_zone_ids::TEST_LAN_ZONE_ID,
    egress_zone: crate::test_zone_ids::TEST_WAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 24,
    ingress_vlan_id: 0,
    owner_rg_id: 0,
    fabric_ingress: false,
    is_reverse,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    forward_ingress_vlan_id: None,
    nat_scope_ifindex: None, }
}

fn app_id_revalidation_hit(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    key: &SessionKey,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    flow: &SessionFlow,
    origin: SessionOrigin,
) -> bool {
    revalidate_zone_policy_on_session_hit(
        forwarding,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        sessions,
        key,
        metadata,
        decision,
        Some(flow),
        crate::afxdp::tests_support::txn_meta_v4(24, 0x10, 54),
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        1_100_000_000,
        1,
        24,
        0,
        origin,
        None,
    )
    .is_none()
}

/// A new pair's first reverse and forward permits leave an already-correct
/// AppID row alone; after a catalog change, the next stale permit restamps it.
#[test]
fn new_pair_same_app_id_skips_restamp_write_and_later_restock_works_12191() {
    use crate::AppCatalogEntry;
    use crate::policy::AppCatalog;

    const PROTO_TCP: u8 = 6;
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: "10.1.2.3".parse().expect("client"),
        dst_ip: "172.16.80.9".parse().expect("server"),
        src_port: 40_000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let decision = app_id_revalidation_decision(NatDecision::default());
    let metadata = app_id_revalidation_metadata(false);
    let reverse_metadata = app_id_revalidation_metadata(true);
    let reverse_key = crate::session::reverse_session_key(&fwd_key, decision.nat);
    let app_entry = |app_id| AppCatalogEntry {
        app_id,
        protocol: PROTO_TCP,
        dst_port_low: 443,
        dst_port_high: 443,
        src_port_low: 0,
        src_port_high: 0,
    };
    let mut snapshot = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snapshot.policies[0].from_zone = "lan".to_string();
    snapshot.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-0.80".into(),
        ifindex: 12,
        family: "inet".into(),
        ip: "172.16.80.9".into(),
        mac: "00:01:02:03:04:05".into(),
        state: "reachable".into(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    let mut forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snapshot);
    forwarding.app_catalog = AppCatalog::from_snapshot(&[app_entry(11)]);

    let mut sessions = SessionTable::new();
    sessions.set_app_id_catalog_epoch(AppCatalog::from_snapshot(&[app_entry(11)]).epoch());
    sessions.set_policy_revalidation_gen(5);
    assert!(sessions.install_with_protocol_with_origin(
        fwd_key.clone(),
        decision,
        metadata.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000_000,
        PROTO_TCP,
        0x02,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        reverse_key.clone(),
        decision,
        reverse_metadata.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000_000,
        PROTO_TCP,
        0x12,
    ));
    assert!(matches!(
        sessions.policy_revalidation_target(&reverse_key),
        PolicyRevalidationTarget::Stale(_)
    ));
    assert!(matches!(
        sessions.policy_revalidation_target(&fwd_key),
        PolicyRevalidationTarget::Stale(_)
    ));

    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let session_id = sessions.session_id_for(&fwd_key);
    let timeout_secs = sessions.timeout_secs_for(&fwd_key);
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &fwd_key,
            decision,
            &metadata,
            0,
            11,
            session_id,
            timeout_secs,
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    let flow = SessionFlow {
        src_ip: fwd_key.src_ip,
        dst_ip: fwd_key.dst_ip,
        forward_key: fwd_key.clone(),
    };
    assert!(app_id_revalidation_hit(
        &forwarding,
        &mut sessions,
        &reverse_key,
        &reverse_metadata,
        decision,
        &flow,
        SessionOrigin::ReverseFlow,
    ));
    assert_eq!(
        sessions.policy_revalidation_target(&reverse_key),
        PolicyRevalidationTarget::Fresh,
        "the first reverse permit must complete stale revalidation"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_writes_for_test(),
        0,
        "the first reverse hit must skip a same-AppID map update"
    );
    assert!(app_id_revalidation_hit(
        &forwarding,
        &mut sessions,
        &fwd_key,
        &metadata,
        decision,
        &flow,
        SessionOrigin::ForwardFlow,
    ));
    assert_eq!(
        sessions.policy_revalidation_target(&fwd_key),
        PolicyRevalidationTarget::Fresh,
        "the first forward permit must complete stale revalidation"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_writes_for_test(),
        0,
        "the first forward hit must skip a same-AppID map update"
    );
    let second_key = SessionKey {
        src_port: fwd_key.src_port + 1,
        ..fwd_key.clone()
    };
    let second_reverse_key = crate::session::reverse_session_key(&second_key, decision.nat);
    assert!(sessions.install_with_protocol_with_origin(
        second_key.clone(),
        decision,
        metadata.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000_000,
        PROTO_TCP,
        0x02,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        second_reverse_key,
        decision,
        reverse_metadata.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000_000,
        PROTO_TCP,
        0x12,
    ));
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &second_key,
            decision,
            &metadata,
            0,
            11,
            sessions.session_id_for(&second_key),
            sessions.timeout_secs_for(&second_key),
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    let second_flow = SessionFlow {
        src_ip: second_key.src_ip,
        dst_ip: second_key.dst_ip,
        forward_key: second_key.clone(),
    };
    assert!(app_id_revalidation_hit(
        &forwarding,
        &mut sessions,
        &second_key,
        &metadata,
        decision,
        &second_flow,
        SessionOrigin::ForwardFlow,
    ));
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_lookups_for_test(),
        0,
        "unchanged catalog must not read conntrack for another new connection"
    );
    forwarding.app_catalog = AppCatalog::from_snapshot(&[app_entry(22)]);
    sessions.set_app_id_catalog_epoch(forwarding.app_catalog.epoch());
    sessions.set_policy_revalidation_gen(6);
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    assert!(app_id_revalidation_hit(
        &forwarding,
        &mut sessions,
        &reverse_key,
        &reverse_metadata,
        decision,
        &flow,
        SessionOrigin::ReverseFlow,
    ));
    assert_eq!(
        sessions.policy_revalidation_target(&reverse_key),
        PolicyRevalidationTarget::Fresh,
        "zone policy becomes fresh even when the AppID conntrack read fails"
    );
    assert!(sessions.app_id_catalog_stale(&fwd_key));
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_lookups_for_test(),
        1,
        "the first changed-catalog permit attempts a conntrack lookup"
    );

    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &fwd_key,
            decision,
            &metadata,
            0,
            11,
            session_id,
            timeout_secs,
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    assert!(app_id_revalidation_hit(
        &forwarding,
        &mut sessions,
        &reverse_key,
        &reverse_metadata,
        decision,
        &flow,
        SessionOrigin::ReverseFlow,
    ));
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&fwd_key)
            .expect("forward conntrack row")
            .app_id,
        22,
        "a later permitted hit must retry and restamp after the map recovers"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_lookups_for_test(),
        2,
        "the recovered map must be read after the first failed attempt"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_writes_for_test(),
        1,
        "a changed AppID must perform exactly one successful map update"
    );
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    assert!(app_id_revalidation_hit(
        &forwarding,
        &mut sessions,
        &second_key,
        &metadata,
        decision,
        &second_flow,
        SessionOrigin::ForwardFlow,
    ));
    assert_eq!(
        sessions.policy_revalidation_target(&second_key),
        PolicyRevalidationTarget::Fresh
    );
    assert!(sessions.app_id_catalog_stale(&second_key));
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_lookups_for_test(),
        1
    );
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &second_key,
            decision,
            &metadata,
            0,
            11,
            sessions.session_id_for(&second_key),
            sessions.timeout_secs_for(&second_key),
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    assert!(app_id_revalidation_hit(
        &forwarding,
        &mut sessions,
        &second_key,
        &metadata,
        decision,
        &second_flow,
        SessionOrigin::ForwardFlow,
    ));
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&second_key)
            .expect("recovered second conntrack row")
            .app_id,
        22
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_lookups_for_test(),
        2
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_app_id_restamp_writes_for_test(),
        1
    );
}

/// A reverse DNAT hit resolves the forward row with the post-NAT service port.
#[test]
fn reverse_stale_dnat_hit_restamps_post_nat_forward_row_12191() {
    use crate::AppCatalogEntry;
    use crate::policy::AppCatalog;

    const PROTO_TCP: u8 = 6;
    let entry = |app_id, port| AppCatalogEntry {
        app_id,
        protocol: PROTO_TCP,
        dst_port_low: port,
        dst_port_high: port,
        src_port_low: 0,
        src_port_high: 0,
    };
    let client = "10.1.2.3".parse().expect("client");
    let vip = "203.0.113.7".parse().expect("VIP");
    let real = "172.16.80.9".parse().expect("server");
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: client,
        dst_ip: vip,
        src_port: 40_000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let fwd_nat = NatDecision {
        rewrite_dst: Some(real),
        rewrite_dst_port: Some(8443),
        ..NatDecision::default()
    };
    let decision = app_id_revalidation_decision(fwd_nat);
    let reverse_decision = app_id_revalidation_decision(fwd_nat.reverse(client, vip, 40_000, 443));
    let metadata = app_id_revalidation_metadata(false);
    let reverse_metadata = app_id_revalidation_metadata(true);
    let reverse_key = crate::session::reverse_session_key(&fwd_key, fwd_nat);
    assert_eq!(
        crate::session::reverse_session_key(&reverse_key, reverse_decision.nat),
        fwd_key
    );

    let catalog1 = AppCatalog::from_snapshot(&[entry(11, 8443), entry(33, 443)]);
    let mut snapshot = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snapshot.policies[0].from_zone = "lan".to_string();
    let mut forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snapshot);
    forwarding.app_catalog = AppCatalog::from_snapshot(&[entry(22, 8443), entry(33, 443)]);
    let mut sessions = SessionTable::new();
    sessions.set_app_id_catalog_epoch(catalog1.epoch());
    sessions.set_policy_revalidation_gen(1);
    assert!(sessions.install_with_protocol_with_origin(
        fwd_key.clone(),
        decision,
        metadata.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000_000,
        PROTO_TCP,
        0x02,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        reverse_key.clone(),
        reverse_decision,
        reverse_metadata.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000_000,
        PROTO_TCP,
        0x10,
    ));
    sessions.mark_policy_revalidated(&fwd_key, PolicyRevalidationKind::LiveEgress);
    sessions.set_policy_revalidation_gen(2);
    sessions.set_app_id_catalog_epoch(forwarding.app_catalog.epoch());
    assert!(matches!(
        sessions.policy_revalidation_target(&reverse_key),
        PolicyRevalidationTarget::Stale(_)
    ));

    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let session_id = sessions.session_id_for(&fwd_key);
    let timeout_secs = sessions.timeout_secs_for(&fwd_key);
    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &fwd_key,
            decision,
            &metadata,
            0,
            catalog1.lookup_admitted(
                PROTO_TCP,
                fwd_key.src_port,
                fwd_key.dst_port,
                false,
                Some(8443),
            ),
            session_id,
            timeout_secs,
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written
    );
    let flow = SessionFlow {
        src_ip: fwd_key.src_ip,
        dst_ip: fwd_key.dst_ip,
        forward_key: fwd_key.clone(),
    };
    assert!(app_id_revalidation_hit(
        &forwarding,
        &mut sessions,
        &reverse_key,
        &reverse_metadata,
        reverse_decision,
        &flow,
        SessionOrigin::ReverseFlow,
    ));
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&fwd_key)
            .expect("reverse hit updates the forward row")
            .app_id,
        22,
        "the post-NAT :8443 app must win over the wire :443 app"
    );
}

/// #12861 fixture: a VLAN trunk. Physical parent 11 inherits the FIRST
/// sub-interface's zone (dmz, 3) in `ifindex_to_zone_id`; the SNAT session
/// arrived on VLAN 50, whose logical unit 13 is in lan (1). Egress 12 is wan
/// (2). The SNAT rule is `lan -> wan`, so the session is valid ONLY when the
/// revalidation resolves `(11, VLAN 50) -> 13` before the zone-pair lookup.
fn snat_vlan_trunk_forwarding_12861() -> ForwardingState {
    let mut forwarding = imported_snat_forwarding(false);
    forwarding.zone_id_to_name.insert(3, "dmz".to_string());
    forwarding.ingress_logical_ifindex.insert((11, 50), 13);
    forwarding.ifindex_to_zone_id.insert(11, 3);
    forwarding.ifindex_to_zone_id.insert(13, 1);
    forwarding.ifindex_unambiguous_zone_id.insert(12, 2);
    forwarding
}

fn snat_vlan_trunk_case_12861(
    forwarding: ForwardingState,
    ingress_ifindex: u32,
    ingress_vlan_id: u16,
    fabric_ingress: bool,
) -> (
    ForwardingState,
    SessionDecision,
    SessionMetadata,
    SessionKey,
) {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        src_port: 45000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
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
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
            rewrite_src_port: Some(45000),
            ..Default::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
    egress_zone: 2,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex,
    ingress_vlan_id,
    owner_rg_id: 1,
    fabric_ingress,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    forward_ingress_vlan_id: None,
    nat_scope_ifindex: None, };
    (forwarding, decision, metadata, key)
}

/// #12861 RED: a dynamic SNAT session admitted on VLAN 50 (lan) of a trunk
/// whose physical parent resolves to dmz must survive an unrelated SNAT
/// generation advance — the rule is `lan -> wan` and the mapping is unchanged.
/// Pre-fix the raw physical ifindex yields `dmz -> wan`, no rule matches, and
/// the live session is revoked.
#[test]
fn source_nat_revalidation_resolves_vlan_logical_ingress_12861() {
    let (forwarding, decision, metadata, key) =
        snat_vlan_trunk_case_12861(snat_vlan_trunk_forwarding_12861(), 11, 50, false);
    let (valid, static_nat, _) = source_nat_translation_still_valid(
        &forwarding,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(
        valid,
        "SNAT session on VLAN 50 (lan) must remain valid; raw physical parent resolves to dmz"
    );
    assert_eq!(static_nat, Some(false));
}

/// #12861 integration edge: advancing the forwarding/SNAT generations on an
/// installed dynamic mapping must not return a live-session revocation.
#[test]
fn source_nat_vlan_logical_ingress_survives_generation_advance_12861() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let mut synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, false),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports");
    synced.metadata.ingress_ifindex = 11;
    synced.metadata.ingress_vlan_id = 50;
    synced.metadata.fabric_ingress = false;
    let key = synced.key.clone();
    let decision = synced.decision;
    let metadata = synced.metadata.clone();
    let origin = synced.origin;
    let static_nat = synced.source_nat_static;
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(synced.into_session_install(1), false));

    // Commit an unrelated source-NAT generation advance without changing the
    // dynamic pool rule or the established translation.
    sessions.set_forwarding_revalidation_gen(2, 2);
    assert!(
        source_nat_revocation_on_session_hit(
            &snat_vlan_trunk_forwarding_12861(),
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            origin,
            static_nat,
            None,
            1_000_000_000,
            None,
        )
        .is_none(),
        "the unchanged SNAT mapping on VLAN 50 must survive revalidation"
    );
}

/// #12861: untagged ingress (VLAN 0) on the same trunk resolves through
/// `(11, 0)`. Pin 11's untagged unit to lan so the session stays valid —
/// the fix must not break the untagged path.
#[test]
fn source_nat_revalidation_untagged_trunk_stays_valid_12861() {
    let mut forwarding = snat_vlan_trunk_forwarding_12861();
    forwarding.ingress_logical_ifindex.insert((11, 0), 13);
    let (forwarding, decision, metadata, key) =
        snat_vlan_trunk_case_12861(forwarding, 11, 0, false);
    let (valid, _, _) = source_nat_translation_still_valid(
        &forwarding,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(valid, "untagged SNAT session on lan unit must remain valid");
}

/// #12861: when the physical ifindex itself is the lan unit (no VLAN
/// subdivision), resolution falls back to the physical index and the session
/// stays valid.
#[test]
fn source_nat_revalidation_physical_lan_stays_valid_12861() {
    let mut forwarding = snat_vlan_trunk_forwarding_12861();
    forwarding.ifindex_to_zone_id.insert(11, 1);
    let (forwarding, decision, metadata, key) =
        snat_vlan_trunk_case_12861(forwarding, 11, 0, false);
    let (valid, _, _) = source_nat_translation_still_valid(
        &forwarding,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(
        valid,
        "SNAT session on a physical lan port must remain valid"
    );
}

/// #12861: fabric-ingress identity keeps the recorded-zone shortcut — the
/// stored zones are authoritative and no live ifindex resolution applies.
#[test]
fn source_nat_revalidation_fabric_keeps_recorded_zones_12861() {
    let (forwarding, decision, metadata, key) =
        snat_vlan_trunk_case_12861(snat_vlan_trunk_forwarding_12861(), 0, 0, true);
    let (valid, _, _) = source_nat_translation_still_valid(
        &forwarding,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(
        valid,
        "fabric SNAT session must keep recorded lan->wan zones"
    );
}

/// #12861 anti-mutant: VLAN 60 legitimately lands in dmz, where no
/// `dmz -> wan` SNAT rule exists. The fix must still revoke — resolving the
/// logical unit must not launder a mapping the live rule set does not express.
#[test]
fn source_nat_revalidation_other_vlan_zone_still_revoked_12861() {
    let mut forwarding = snat_vlan_trunk_forwarding_12861();
    forwarding.ingress_logical_ifindex.insert((11, 60), 14);
    forwarding.ifindex_to_zone_id.insert(14, 3);
    let (forwarding, decision, metadata, key) =
        snat_vlan_trunk_case_12861(forwarding, 11, 60, false);
    let (valid, _, _) = source_nat_translation_still_valid(
        &forwarding,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(
        !valid,
        "SNAT session arriving on a dmz VLAN must not match the lan->wan rule"
    );
}

// ---------------------------------------------------------------------------
// #12867: zone-policy revalidation must judge the ORIGINAL pre-SNAT source of
// a translated forward-wire alias, never the public tuple on the wire.
// ---------------------------------------------------------------------------

/// #12867 scenario kit: a canonical SNAT session installed under its ORIGINAL
/// tuple — the production shape, since the local forward-wire index maps the
/// translated tuple onto exactly that row — plus the translated retransmission
/// that arrives carrying the public source.
struct SnatWireAliasCase12867 {
    original: SessionKey,
    wire: SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
}

fn snat_wire_alias_case_12867(nat: NatDecision) -> SnatWireAliasCase12867 {
    let original = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: libc::IPPROTO_TCP as u8,
        src_ip: "10.0.0.1".parse().expect("private source"),
        dst_ip: "198.51.100.9".parse().expect("public destination"),
        src_port: 45_000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let decision = app_id_revalidation_decision(nat);
    let wire = crate::session::forward_wire_key(&original, decision.nat);
    SnatWireAliasCase12867 {
        original,
        wire,
        decision,
        metadata: app_id_revalidation_metadata(false),
    }
}

/// A `lan -> wan` permit whose source-address and source-port selectors are
/// separately controllable, so either field being read off the post-SNAT wire
/// alias is independently observable. Everything else is `any`.
fn snat_alias_policy_12867(source_addresses: &[&str], source_port: &str) -> ForwardingState {
    let mut snapshot = crate::afxdp::test_fixtures::policy_deny_snapshot();
    let rule = &mut snapshot.policies[0];
    rule.from_zone = "lan".to_string();
    rule.source_addresses = source_addresses.iter().map(|s| (*s).to_string()).collect();
    rule.applications = vec!["source-port-probe".to_string()];
    rule.application_terms = vec![crate::protocol::PolicyApplicationSnapshot {
        name: "source-port-probe".to_string(),
        protocol: "tcp".to_string(),
        source_port: source_port.to_string(),
        destination_port: String::new(),
        ..Default::default()
    }];
    crate::afxdp::forwarding_build::build_forwarding_state(&snapshot)
}

fn install_stale_alias_session_12867(
    case: &SnatWireAliasCase12867,
    install_key: &SessionKey,
) -> SessionTable {
    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin(
        install_key.clone(),
        case.decision,
        case.metadata.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000_000,
        libc::IPPROTO_TCP as u8,
        0x10,
    ));
    sessions.set_policy_revalidation_gen(2);
    sessions
}

fn revalidate_alias_hit_12867(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    case: &SnatWireAliasCase12867,
    session_key: &SessionKey,
    flow: &SessionFlow,
) -> Option<PolicyRevocation> {
    revalidate_zone_policy_on_session_hit(
        forwarding,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        sessions,
        session_key,
        &case.metadata,
        case.decision,
        Some(flow),
        crate::afxdp::tests_support::txn_meta_v4(24, 0x10, 54),
        false,
        false,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        1_100_000_000,
        1,
        24,
        0,
        SessionOrigin::ForwardFlow,
        // A stale local hit has no resolver-supplied original: the canonical
        // key of the entry it judged is the original-tuple supply.
        None,
    )
}

/// #12867 RED: a stale forward revalidation of a translated wire alias must
/// judge the canonical ORIGINAL source. Master judged the arriving public
/// tuple, so a permit naming only the original private source revoked the
/// live session (fail-closed against the wrong question), while a permit
/// naming only the translated public source kept it flowing — the fail-open
/// the issue reports. Both directions are pinned.
#[test]
fn zone_policy_snat_wire_alias_stale_judges_canonical_source_12867() {
    let case = snat_wire_alias_case_12867(NatDecision {
        rewrite_src: Some("203.0.113.10".parse().expect("public pool source")),
        rewrite_src_port: Some(50_000),
        ..NatDecision::default()
    });
    assert_ne!(case.original.src_ip, case.wire.src_ip);
    assert_ne!(case.original.src_port, case.wire.src_port);
    let flow = SessionFlow {
        src_ip: case.wire.src_ip,
        dst_ip: case.wire.dst_ip,
        forward_key: case.wire.clone(),
    };

    // Permit names ONLY the original private source.
    let forwarding = snat_alias_policy_12867(&["10.0.0.1/32"], "");
    let mut sessions = install_stale_alias_session_12867(&case, &case.original);
    let revocation =
        revalidate_alias_hit_12867(&forwarding, &mut sessions, &case, &case.original, &flow);
    assert!(
        revocation.is_none(),
        "the stale alias must match its original-source permit"
    );
    assert_eq!(
        sessions.policy_revalidation_target(&case.original),
        PolicyRevalidationTarget::Fresh,
        "the original-source permit must stamp the canonical row current"
    );

    // Permit names ONLY the translated public source: the alias must not
    // borrow it.
    let forwarding = snat_alias_policy_12867(&["203.0.113.10/32"], "");
    let mut sessions = install_stale_alias_session_12867(&case, &case.original);
    let revocation =
        revalidate_alias_hit_12867(&forwarding, &mut sessions, &case, &case.original, &flow);
    assert!(
        revocation
            .as_ref()
            .is_some_and(|revocation| revocation.canonical_key == Some(case.original.clone())),
        "a public-source permit must not keep the alias alive"
    );
}

/// #12867: the sessionless (#10582 keep-transient) verdict judges the
/// resolver-authenticated ORIGINAL tuple, and a translated sessionless
/// arrival without one fails closed instead of borrowing a public-source
/// permit.
#[test]
fn zone_policy_sessionless_snat_alias_uses_original_or_fails_closed_12867() {
    let case = snat_wire_alias_case_12867(NatDecision {
        rewrite_src: Some("203.0.113.10".parse().expect("public pool source")),
        rewrite_src_port: Some(50_000),
        ..NatDecision::default()
    });
    let flow = SessionFlow {
        src_ip: case.wire.src_ip,
        dst_ip: case.wire.dst_ip,
        forward_key: case.wire.clone(),
    };
    let meta = crate::afxdp::tests_support::txn_meta_v4(24, 0x10, 54);
    let from_source = FromZoneSource::LiveIfindex {
        ifindex: 24,
        vlan: 0,
    };

    // The authenticated original matches an original-source permit: the
    // sessionless packet forwards.
    let forwarding = snat_alias_policy_12867(&["10.0.0.1/32"], "");
    assert!(
        sessionless_zone_policy_verdict(
            &forwarding,
            case.decision,
            &case.metadata,
            &flow,
            meta,
            from_source,
            SessionOrigin::SyncImport,
            1_100_000_000,
            Some(&case.original),
            None,
        )
        .is_none(),
        "the sessionless alias must match its original-source permit"
    );

    // Without the authenticated original, even an any-source permit must not
    // judge the public tuple: fail closed with a KEYLESS drop.
    let any_forwarding = snat_alias_policy_12867(&["any"], "");
    assert!(
        sessionless_zone_policy_verdict(
            &any_forwarding,
            case.decision,
            &case.metadata,
            &flow,
            meta,
            from_source,
            SessionOrigin::SyncImport,
            1_100_000_000,
            None,
            None,
        )
        .is_some_and(|revocation| revocation.canonical_key.is_none()),
        "an unauthenticated translated arrival must fail closed, not borrow a public-source permit"
    );
}

/// #12867 discriminator pins: a port-only translation (address preserved)
/// still judges the ORIGINAL port, and an original-direction packet of that
/// session is judged normally — the preserved address must not be misread as
/// a translated arrival.
#[test]
fn zone_policy_port_only_snat_judges_original_port_12867() {
    let case = snat_wire_alias_case_12867(NatDecision {
        rewrite_src: Some("10.0.0.1".parse().expect("address-preserving pool")),
        rewrite_src_port: Some(50_000),
        ..NatDecision::default()
    });
    // The alias differs from the original in the PORT only.
    assert_eq!(case.original.src_ip, case.wire.src_ip);
    assert_ne!(case.original.src_port, case.wire.src_port);

    // Permit names the ORIGINAL source port: the translated alias arrival
    // must match it through the canonical key (master judged the translated
    // port and revoked).
    let forwarding = snat_alias_policy_12867(&["any"], "45000");
    let alias_flow = SessionFlow {
        src_ip: case.wire.src_ip,
        dst_ip: case.wire.dst_ip,
        forward_key: case.wire.clone(),
    };
    let mut sessions = install_stale_alias_session_12867(&case, &case.original);
    let revocation = revalidate_alias_hit_12867(
        &forwarding,
        &mut sessions,
        &case,
        &case.original,
        &alias_flow,
    );
    assert!(
        revocation.is_none(),
        "the port-only alias must match its original source port"
    );
    assert_eq!(
        sessions.policy_revalidation_target(&case.original),
        PolicyRevalidationTarget::Fresh,
        "the original-port permit must stamp the canonical row current"
    );

    // An ORIGINAL-direction packet of the same session is judged normally —
    // the preserved address must not trip the translated-arrival decline.
    let original_flow = SessionFlow {
        src_ip: case.original.src_ip,
        dst_ip: case.original.dst_ip,
        forward_key: case.original.clone(),
    };
    let mut sessions = install_stale_alias_session_12867(&case, &case.original);
    let revocation = revalidate_alias_hit_12867(
        &forwarding,
        &mut sessions,
        &case,
        &case.original,
        &original_flow,
    );
    assert!(
        revocation.is_none(),
        "an original-direction port-only SNAT packet must be judged, not declined"
    );
    assert_eq!(
        sessions.policy_revalidation_target(&case.original),
        PolicyRevalidationTarget::Fresh,
        "the original-direction packet must stamp the canonical row current"
    );
}

/// #12867: a row keyed on its own TRANSLATED tuple (a fabric wire seed or a
/// materialized alias replica) has no authenticated original on this node.
/// The stale arm must decline — neither judging nor stamping the public
/// tuple — rather than revoke on a verdict no walk derived. The next packet
/// resolves through the canonical row instead (the placeholder bypass in the
/// lookup), where the original selectors are derivable.
#[test]
fn zone_policy_translated_keyed_row_declines_without_stamping_12867() {
    let case = snat_wire_alias_case_12867(NatDecision {
        rewrite_src: Some("203.0.113.10".parse().expect("public pool source")),
        rewrite_src_port: Some(50_000),
        ..NatDecision::default()
    });
    let flow = SessionFlow {
        src_ip: case.wire.src_ip,
        dst_ip: case.wire.dst_ip,
        forward_key: case.wire.clone(),
    };
    // No lan -> wan rule exists in the plain snapshot: only the default deny.
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
        &crate::afxdp::test_fixtures::policy_deny_snapshot(),
    );
    let mut sessions = install_stale_alias_session_12867(&case, &case.wire);
    let revocation =
        revalidate_alias_hit_12867(&forwarding, &mut sessions, &case, &case.wire, &flow);
    assert!(
        revocation.is_none(),
        "a translated-keyed row must be declined, not revoked on an underivable verdict"
    );
    assert!(
        matches!(
            sessions.policy_revalidation_target(&case.wire),
            PolicyRevalidationTarget::Stale(_)
        ),
        "the decline must not stamp the public tuple fresh"
    );
}

/// #13652: reverse-hit SNAT fixture. Builds the forward/reverse pair of an
/// imported dynamic-SNAT session (wire tuple 10.0.0.1:45000 ->
/// 198.51.100.1:443 translated to 203.0.113.10). Returns the call
/// arguments a reverse-direction session hit carries: the reverse row's
/// key/metadata/decision, the forward key, and the forward decision.
fn reverse_snat_case_13652() -> (
    SessionKey,
    SessionKey,
    SessionDecision,
    SessionMetadata,
    SessionDecision,
    SessionMetadata,
    SessionOrigin,
    Option<bool>,
) {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    let forward_key = synced.key.clone();
    let forward_decision = synced.decision.clone();
    let reverse_key = crate::session::reverse_session_key(&forward_key, forward_decision.nat);
    let reverse_decision = SessionDecision {
        nat: forward_decision.nat.reverse(
            forward_key.src_ip,
            forward_key.dst_ip,
            forward_key.src_port,
            forward_key.dst_port,
        ),
        ..forward_decision
    };
    let mut reverse_metadata = synced.metadata.clone();
    reverse_metadata.is_reverse = true;
    reverse_metadata.ingress_zone = synced.metadata.egress_zone;
    reverse_metadata.egress_zone = synced.metadata.ingress_zone;
    (
        forward_key,
        reverse_key,
        forward_decision,
        synced.metadata.clone(),
        reverse_decision,
        reverse_metadata,
        synced.origin,
        synced.source_nat_static,
    )
}

fn reverse_snat_hit_13652(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    case: &(
        SessionKey,
        SessionKey,
        SessionDecision,
        SessionMetadata,
        SessionDecision,
        SessionMetadata,
        SessionOrigin,
        Option<bool>,
    ),
) -> Option<PolicyRevocation> {
    let flow = SessionFlow {
        src_ip: case.1.src_ip,
        dst_ip: case.1.dst_ip,
        forward_key: case.1.clone(),
    };
    let mut observed_metadata = case.5.clone_without_policy_counter();
    // The reverse row has no observed ingress identity; simulate a reply
    // arriving on VLAN 200, distinct from the forward ingress.
    observed_metadata.ingress_ifindex = 12;
    source_nat_revocation_on_session_hit_with_ingress(
        forwarding,
        sessions,
        &case.1,
        &observed_metadata,
        12,
        200,
        case.4,
        &flow,
        case.6,
        case.7,
        None,
        1_000_000_000,
        None,
        false,
        None,
        None,
    )
}

/// #15958 fold: fabric-shaped variant of `reverse_snat_hit_13652`. The
/// companion row keeps its own (zeroed) ingress identity and the packet
/// arrives on fabric ifindex 4, so the provenance-less synced-companion
/// shape reaches the gate unchanged instead of being rewritten to the
/// VLAN-200 observation the ordinary helper simulates.
fn reverse_snat_hit_fabric_15958(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    case: &(
        SessionKey,
        SessionKey,
        SessionDecision,
        SessionMetadata,
        SessionDecision,
        SessionMetadata,
        SessionOrigin,
        Option<bool>,
    ),
) -> Option<PolicyRevocation> {
    let flow = SessionFlow {
        src_ip: case.1.src_ip,
        dst_ip: case.1.dst_ip,
        forward_key: case.1.clone(),
    };
    let observed_metadata = case.5.clone_without_policy_counter();
    source_nat_revocation_on_session_hit_with_ingress(
        forwarding,
        sessions,
        &case.1,
        &observed_metadata,
        4,
        0,
        case.4,
        &flow,
        case.6,
        case.7,
        None,
        1_000_000_000,
        None,
        false,
        None,
        None,
    )
}

/// #13652: a keep-transient reverse hit (the reverse row is not in the
/// worker's local table) must still revalidate its forward companion's
/// translation when the SNAT rule has been withdrawn, exactly like the
/// forward `NoLocalEntry` arm checks the wire tuple sessionlessly. The
/// revocation derives from the forward entry: its canonical key, decision
/// and origin. Pre-fix this returned `None` at the first `?` — the stale
/// reply was reverse-translated and forwarded.
#[test]
fn reverse_transient_hit_revokes_when_snat_rule_withdrawn_13652() {
    let case = reverse_snat_case_13652();
    let mut no_rules = imported_snat_forwarding(false);
    no_rules.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.0.clone(),
        case.2,
        case.3.clone(),
        case.6,
        1_000_000,
        case.0.protocol,
        0x02,
    ));
    sessions.mark_source_nat_revalidated(&case.0, Some(false));
    sessions.set_forwarding_revalidation_gen(2, 2);
    let revocation = reverse_snat_hit_13652(&no_rules, &mut sessions, &case);
    let revocation = revocation.expect(
        "a transient reverse hit whose translation the live NAT config no longer expresses must revoke",
    );
    assert_eq!(revocation.canonical_key.as_ref(), Some(&case.0));
    assert_eq!(revocation.decision.nat, case.2.nat);
    assert_eq!(revocation.origin, case.6);
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #13652 control: an unchanged SNAT rule keeps the transient reverse hit
/// alive — the sessionless check must validate, not blanket-revoke.
#[test]
fn reverse_transient_hit_survives_unchanged_snat_13652() {
    let case = reverse_snat_case_13652();
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.0.clone(),
        case.2,
        case.3.clone(),
        case.6,
        1_000_000,
        case.0.protocol,
        0x02,
    ));
    sessions.mark_source_nat_revalidated(&case.0, Some(false));
    sessions.set_forwarding_revalidation_gen(2, 2);
    assert!(
        reverse_snat_hit_13652(&imported_snat_forwarding(false), &mut sessions, &case).is_none(),
        "an unchanged dynamic SNAT must survive a transient reverse hit"
    );
}

/// #16215 fold (Opus blocker): a REVERSE hit must never substitute the
/// packet's decision into the forward judgment. The reply's decision
/// egresses the LAN side; judging the forward SNAT against that egress
/// reads the wrong zone pair and revokes a valid translation. Reverse
/// hits keep the stored forward decision.
///
/// RED-on-revert: dropping the `!metadata.is_reverse` guard substitutes
/// the reply decision (LAN egress 99, not in the egress map's WAN row)
/// and this valid translation revokes.
#[test]
fn reverse_hit_never_substitutes_reply_decision_16215() {
    let mut case = reverse_snat_case_13652();
    // The reply packet's re-resolved decision: LAN-side egress 99 with a
    // locally-forwarding disposition — exactly the shape the unguarded
    // substitution would judge the forward SNAT against.
    case.4.resolution.disposition = ForwardingDisposition::ForwardCandidate;
    case.4.resolution.egress_ifindex = 99;
    case.4.resolution.tx_ifindex = 99;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.0.clone(),
        case.2,
        case.3.clone(),
        case.6,
        1_000_000,
        case.0.protocol,
        0x02,
    ));
    sessions.mark_source_nat_revalidated(&case.0, Some(false));
    sessions.set_forwarding_revalidation_gen(2, 2);
    assert!(
        reverse_snat_hit_13652(&imported_snat_forwarding(false), &mut sessions, &case).is_none(),
        "a reverse hit with a valid translation must survive; the reply decision must not be substituted (#16215)"
    );
    assert!(
        sessions.entry_with_origin(&case.0).is_some(),
        "the forward row must survive its reverse hit"
    );
}

/// #13652: a locally present reverse row without its forward companion
/// must still run the reverse-translated tuple's sessionless source-NAT
/// check. Missing local ownership means drop-only revocation, not permission
/// to carry an obsolete translation.
#[test]
fn reverse_hit_without_local_forward_companion_revokes_sessionlessly_13652() {
    let case = reverse_snat_case_13652();
    let mut no_rules = imported_snat_forwarding(false);
    no_rules.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    let revocation = reverse_snat_hit_13652(&no_rules, &mut sessions, &case)
        .expect("a reverse hit with stale SNAT and no local forward row must drop");
    assert!(
        revocation.canonical_key.is_none(),
        "sessionless revocation must not claim ownership of a peer row"
    );
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
    assert_eq!(
        sessions.len(),
        1,
        "sessionless validation does not tear down a row"
    );
}

/// #13652 control (guarded twin): forward row installed and stale, reverse
/// row installed — the pre-existing path revokes on a withdrawn rule.
#[test]
fn reverse_installed_pair_revokes_when_snat_rule_withdrawn_13652() {
    let case = reverse_snat_case_13652();
    let mut no_rules = imported_snat_forwarding(false);
    no_rules.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.0.clone(),
        case.2,
        case.3.clone(),
        case.6,
        1_000_000,
        case.0.protocol,
        0x02,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    sessions.mark_source_nat_revalidated(&case.0, Some(false));
    sessions.set_forwarding_revalidation_gen(2, 2);
    let revocation = reverse_snat_hit_13652(&no_rules, &mut sessions, &case)
        .expect("an installed reverse hit must revoke when the SNAT rule is withdrawn");
    assert_eq!(revocation.canonical_key.as_ref(), Some(&case.0));
}

/// #13771 regression fixture: no reverse row retained. The synthesized
/// reverse metadata deliberately has no observed ingress interface, as in
/// production, and its resolution is for traffic back toward the client.
fn reverse_snat_case_from_production_13771(
    forwarding: &ForwardingState,
) -> (
    SessionKey,
    SessionKey,
    SessionDecision,
    SessionMetadata,
    SessionDecision,
    SessionMetadata,
    SessionOrigin,
    Option<bool>,
) {
    let (
        forward_key,
        _reverse_key,
        forward_decision,
        forward_metadata,
        _reverse_decision,
        _reverse_metadata,
        origin,
        provenance,
    ) = reverse_snat_case_13652();
    // #17080: obtain the match from the REAL local finder on an
    // installed SNAT forward row (the pre-#17080 fixture hand-built it,
    // which hid the finders' zeroed aux). RED pre-fix: the finder
    // returned aux.source_nat_static None and the assert below failed.
    let mut finder_sessions = crate::session::SessionTable::new();
    assert!(finder_sessions.install_with_protocol_with_origin_and_source_nat(
        forward_key.clone(),
        forward_decision,
        SessionMetadata {
            ingress_ifindex: 11,
            ingress_vlan_id: forwarding
                .egress
                .get(&11)
                .map(|iface| iface.vlan_id)
                .expect("LAN interface"),
            nat_scope_ifindex: Some(11),
            ..forward_metadata.clone()
        },
        origin,
        1_000_000,
        forward_key.protocol,
        0x10,
        provenance,
    ));
    let reply_key = crate::session::reverse_session_key(&forward_key, forward_decision.nat);
    let crate::session::ForwardNatExpiryProbe::Live(mut forward_match) =
        finder_sessions.find_forward_nat_match_expiry(&reply_key, 1_000_000, |_| 0)
    else {
        panic!("#17080 fixture: local finder must find the installed SNAT forward row");
    };
    assert_eq!(
        forward_match.aux.source_nat_static, provenance,
        "#17080: the local finder must preserve the forward row's SNAT provenance"
    );
    // The production synthesis reads the observed forward ingress
    // identity from the match metadata; keep the fixture's LAN stamp.
    forward_match.metadata.ingress_ifindex = 11;
    forward_match.metadata.nat_scope_ifindex = Some(11);
    let reverse = crate::afxdp::shared_ops::build_reverse_session_from_forward_match(
        forwarding,
        &BTreeMap::new(),
        &Arc::new(crate::afxdp::ShardedNeighborMap::new()),
        forward_match,
        0,
        0,
    );
    let reverse_key = crate::session::reverse_session_key(&forward_key, forward_decision.nat);
    assert_eq!(reverse.aux.source_nat_static, Some(false));
    assert_eq!(
        reverse.decision.resolution.egress_ifindex, 11,
        "production reverse synthesis resolves toward the client-side LAN"
    );
    (
        forward_key,
        reverse_key,
        forward_decision,
        forward_metadata,
        reverse.decision,
        reverse.metadata,
        origin,
        reverse.aux.source_nat_static,
    )
}

/// #13771 fixture: distinct LAN (11) and WAN (12) interfaces, with an
/// unchanged interface-SNAT rule and optionally an interface-scoped pool.
fn reverse_snat_forwarding_13771(with_pool: bool) -> ForwardingState {
    let mut forwarding = imported_snat_forwarding(false);
    forwarding.ifindex_to_zone_id.insert(11, 1);
    forwarding.ifindex_to_zone_id.insert(12, 2);
    forwarding
        .ifindex_to_config_name
        .insert(11, "ge-0/0/0.0".to_string());
    forwarding
        .ifindex_to_config_name
        .insert(12, "ge-0/0/1.0".to_string());
    forwarding.egress.insert(
        11,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some("10.0.0.254".parse().expect("LAN IPv4")),
            primary_v6: None,
        },
    );
    forwarding
        .egress
        .get_mut(&12)
        .expect("WAN interface")
        .primary_v4 = Some("203.0.113.10".parse().expect("WAN IPv4"));
    let next_hop = Ipv4Addr::new(10, 0, 0, 254);
    forwarding.routes_v4.insert(
        "inet.0".to_string(),
        vec![RouteEntryV4 {
            prefix: PrefixV4::from_net(
                Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 24).expect("LAN route"),
            ),
            next_hops: vec![RouteNextHopV4 {
                next_hop: Some(next_hop),
                ifindex: 11,
                logical_interface_id: 0,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 0,
            mtu: 1500,
            rule_priority: 0,
        }],
    );
    forwarding
        .neighbors
        .insert((11, IpAddr::V4(next_hop)), NeighborEntry { mac: [0; 6] });
    let rules = if with_pool {
        vec![crate::protocol::SourceNATRuleSnapshot {
            name: "scoped-pool".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            from_interface: "ge-0/0/0.0".to_string(),
            to_interface: "ge-0/0/1.0".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        }]
    } else {
        vec![crate::protocol::SourceNATRuleSnapshot {
            name: "iface-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            interface_mode: true,
            ..Default::default()
        }]
    };
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&rules);
    forwarding
}

/// #13771: unchanged interface-SNAT must survive a reverse hit without a
/// local forward companion. The companion resolution points toward LAN, but
/// the source-NAT validator must use the original forward LAN->WAN context.
#[test]
fn reverse_without_companion_unchanged_interface_snat_survives_13771() {
    for with_pool in [false, true] {
        let forwarding = reverse_snat_forwarding_13771(with_pool);
        let case = reverse_snat_case_from_production_13771(&forwarding);
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        assert!(
            reverse_snat_hit_13652(&forwarding, &mut sessions, &case).is_none(),
            "unchanged interface-SNAT must survive (pool={with_pool})"
        );
    }
}
/// #13789: reverse-side VLAN 200 must not replace forward ingress VLAN 100
/// when validating a companion-less SNAT translation.
#[test]
fn reverse_without_companion_uses_forward_vlan_for_snat_scope_13789() {
    let mut forwarding = reverse_snat_forwarding_13771(true);
    forwarding
        .egress
        .get_mut(&11)
        .expect("LAN interface")
        .vlan_id = 100;
    forwarding.ingress_logical_ifindex.insert((11, 200), 14);
    forwarding
        .ifindex_to_config_name
        .insert(11, "ge-0/0/0.100".to_string());
    forwarding
        .ifindex_to_config_name
        .insert(14, "ge-0/0/0.200".to_string());
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "forward-vlan-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            from_interface: "ge-0/0/0.100".to_string(),
            to_interface: "ge-0/0/1.0".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        }]);
    let case = reverse_snat_case_from_production_13771(&forwarding);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(
        reverse_snat_hit_13652(&forwarding, &mut sessions, &case).is_none(),
        "forward VLAN 100 SNAT must survive reverse ingress on VLAN 200"
    );
}

/// #13789 symmetry control: equal forward/reverse VLANs still validate.
#[test]
fn reverse_without_companion_symmetric_vlan_snat_scope_survives_13789() {
    let mut forwarding = reverse_snat_forwarding_13771(true);
    forwarding
        .egress
        .get_mut(&11)
        .expect("LAN interface")
        .vlan_id = 200;
    forwarding.ingress_logical_ifindex.insert((11, 200), 14);
    forwarding
        .ifindex_to_config_name
        .insert(14, "ge-0/0/0.200".to_string());
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "symmetric-vlan-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            from_interface: "ge-0/0/0.200".to_string(),
            to_interface: "ge-0/0/1.0".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        }]);
    let case = reverse_snat_case_from_production_13771(&forwarding);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(
        reverse_snat_hit_13652(&forwarding, &mut sessions, &case).is_none(),
        "symmetric VLAN SNAT scope must survive"
    );
}

/// #13771 negative control: withdrawing SNAT still revokes a
/// companion-less reverse hit.
#[test]
fn reverse_without_companion_withdrawn_snat_revokes_13771() {
    let forwarding = reverse_snat_forwarding_13771(false);
    let case = reverse_snat_case_from_production_13771(&forwarding);
    let mut no_rules = forwarding.clone();
    no_rules.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    let revocation = reverse_snat_hit_13652(&no_rules, &mut sessions, &case)
        .expect("withdrawn SNAT must revoke a companion-less reverse hit");
    assert!(revocation.canonical_key.is_none());
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #13771: when local-only SNAT provenance is missing, unchanged rules must
/// not validate a synthesized reverse row by guessing dynamic vs static.
#[test]
fn reverse_without_companion_missing_snat_provenance_fails_closed_13771() {
    let forwarding = reverse_snat_forwarding_13771(false);
    let mut case = reverse_snat_case_from_production_13771(&forwarding);
    case.7 = None;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    let revocation = reverse_snat_hit_13652(&forwarding, &mut sessions, &case)
        .expect("missing SNAT provenance remains fail-closed");
    assert!(revocation.canonical_key.is_none());
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #13910: #13789's early return skipped the provenance fail-closed arm for
/// companion-less NAT64/NPTv6 reverse hits too. The source-NAT validator
/// returns (true, None) unconditionally for NAT64/NPTv6, so missing forward
/// VLAN provenance was their only stale-translation guard.
#[test]
fn reverse_without_companion_nat64_nptv6_missing_provenance_fails_closed_13910() {
    for (shape, nat64, nptv6) in [
        ("nat64", true, false),
        ("nptv6", false, true),
        ("nat64+nptv6", true, true),
    ] {
        let forwarding = reverse_snat_forwarding_13771(false);
        let mut case = reverse_snat_case_from_production_13771(&forwarding);
        case.5.forward_ingress_vlan_id = None;
        assert!(
            case.5.forward_ingress_vlan_id.is_none(),
            "{shape}: fixture must have missing forward VLAN provenance"
        );
        case.4.nat.nat64 = nat64;
        case.4.nat.nptv6 = nptv6;
        case.4.nat.rewrite_src = Some("203.0.113.10".parse().expect("translated source"));
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        let revocation =
            reverse_snat_hit_13652(&forwarding, &mut sessions, &case).unwrap_or_else(|| {
                panic!(
                    "{shape}: translated reverse hit without forward VLAN provenance \
                     must fail closed"
                )
            });
        assert!(revocation.canonical_key.is_none());
        assert!(matches!(
            revocation.reason,
            PolicyRevocationReason::StaleSourceNat
        ));
        assert_eq!(
            sessions.len(),
            0,
            "{shape}: drop-only verdict installs nothing"
        );
    }
}

/// #13910 control (NAT64): with recorded forward VLAN provenance the hit is
/// not rejected by the provenance arm. NAT64 stays exempt from rule-table
/// re-derivation (#14315: prefix-driven, no withdrawn rule to consult), so
/// provenance remains its only stale-translation guard.
/// The NPTv6 shape moved to
/// `reverse_without_companion_nptv6_rederived_14315`: #14315 now re-derives
/// NPTv6 from live state, and this fixture's forwarding carries no NPTv6 rule
/// (its rewrite is an IPv4 SNAT pool address), so it correctly fails closed.
#[test]
fn reverse_without_companion_nat64_nptv6_with_provenance_survives_13910() {
    let forwarding = reverse_snat_forwarding_13771(false);
    let mut case = reverse_snat_case_from_production_13771(&forwarding);
    case.5.forward_ingress_vlan_id = Some(100);
    case.4.nat.nat64 = true;
    case.4.nat.nptv6 = false;
    case.4.nat.rewrite_src = Some("203.0.113.10".parse().expect("translated source"));
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(
        reverse_snat_hit_13652(&forwarding, &mut sessions, &case).is_none(),
        "nat64: recorded forward provenance must let the reverse hit pass"
    );
}

/// #14315: a companion-less NPTv6 reverse hit is re-derived from live NPTv6
/// state. The #13910 fixture carries no such rule, so it now fails closed
/// even with forward VLAN provenance — the pre-#14315 blanket
/// `(destination_valid, None)` return for `nptv6` is gone.
#[test]
fn reverse_without_companion_nptv6_rederived_14315() {
    let forwarding = reverse_snat_forwarding_13771(false);
    let mut case = reverse_snat_case_from_production_13771(&forwarding);
    case.5.forward_ingress_vlan_id = Some(100);
    case.4.nat.nat64 = false;
    case.4.nat.nptv6 = true;
    case.4.nat.rewrite_src = Some("203.0.113.10".parse().expect("translated source"));
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(
        reverse_snat_hit_13652(&forwarding, &mut sessions, &case).is_some(),
        "nptv6: no live NPTv6 rule re-derives the stored rewrite, so it must fail closed (#14315)"
    );
}

/// #13910 pin of #13789's intended narrowing: a companion-less reverse hit
/// with NO source rewrite and no NAT64/NPTv6 translation is deliberately
/// permitted through to the ordinary policy gate despite missing forward
/// VLAN provenance.
/// #15958 fold (1): the fabric decline must NOT bypass the #13910
/// missing-provenance fail-close for NAT64/NPTv6 rows. Same shape as
/// `reverse_without_companion_nat64_nptv6_missing_provenance_fails_closed_13910`
/// but with `fabric_ingress = true` and no recorded NAT scope — the
/// exact row class the #15958 exemption declines for plain SNAT. The
/// type guard must keep these revoked: their validator exempts
/// rule-table re-derivation (NAT64) or re-derives from live prefix
/// state (NPTv6, #14315), so provenance is their only guard.
#[test]
fn fabric_nat64_nptv6_missing_provenance_still_fails_closed_15958() {
    for (shape, nat64, nptv6) in [
        ("nat64", true, false),
        ("nptv6", false, true),
        ("nat64+nptv6", true, true),
    ] {
        let forwarding = reverse_snat_forwarding_13771(false);
        let mut case = reverse_snat_case_from_production_13771(&forwarding);
        case.5.forward_ingress_vlan_id = None;
        case.5.fabric_ingress = true;
        case.5.nat_scope_ifindex = None;
        // Round 2: NAT64/NPTv6 mint no dynamic provenance at admission
        // (`source_nat_static` stays `None`), so the production row
        // presents unknown provenance — that, not the type bit alone,
        // must already keep it out of the decline.
        case.7 = None;
        assert!(
            case.5.forward_ingress_vlan_id.is_none() && case.5.fabric_ingress,
            "{shape}: fixture must be fabric with missing VLAN provenance"
        );
        case.4.nat.nat64 = nat64;
        case.4.nat.nptv6 = nptv6;
        case.4.nat.rewrite_src = Some("203.0.113.10".parse().expect("translated source"));
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        let revocation = reverse_snat_hit_fabric_15958(&forwarding, &mut sessions, &case)
            .unwrap_or_else(|| {
                panic!(
                    "{shape}: fabric NAT64/NPTv6 without forward VLAN provenance \
                     must still fail closed (#13910 type guard)"
                )
            });
        assert!(revocation.canonical_key.is_none());
        assert!(matches!(
            revocation.reason,
            PolicyRevocationReason::StaleSourceNat
        ));
    }
}

/// #15958 round 3: defense-in-depth pin for the NAT64/NPTv6 type
/// conjunct ALONE. The cell above presents provenance `None` (the
/// production NAT64/NPTv6 shape — admission mints no marker for them),
/// so it cannot distinguish dropping `!(nat64 || nptv6)` from dropping
/// the `source_nat_static == Some(false)` equality: either mutation
/// leaves it revoked. This variant presents positive dynamic
/// provenance (`Some(false)`) TOGETHER with a type bit and no
/// destination rewrite, so ONLY the type conjunct keeps it out of the
/// decline: deleting `&& !(forward_decision.nat.nat64 ||
/// forward_decision.nat.nptv6)` from the decline reds exactly this
/// cell (the production `None` cells above stay green, because the
/// provenance conjunct still excludes them). No current production
/// producer mints this combination — NAT64/NPTv6 admission never sets
/// `Some(false)` — which is precisely why the conjunct is defense in
/// depth and must be pinned rather than deleted as redundant. The
/// scope is stamped (`Some(11)`) so the post-decline validator is
/// actually reached under the mutation — a scope-less row return-`None`s
/// at the #15176 scope arm regardless of translation validity.
#[test]
fn fabric_typed_dynamic_provenance_still_fails_closed_15958() {
    for (shape, nat64, nptv6) in [
        ("nat64", true, false),
        ("nptv6", false, true),
        ("nat64+nptv6", true, true),
    ] {
        let forwarding = reverse_snat_forwarding_13771(false);
        let mut case = reverse_snat_case_from_production_13771(&forwarding);
        case.5.forward_ingress_vlan_id = None;
        case.5.fabric_ingress = true;
        case.5.nat_scope_ifindex = Some(11);
        case.7 = Some(false);
        assert!(
            case.5.forward_ingress_vlan_id.is_none() && case.5.fabric_ingress,
            "{shape}: fixture must be fabric with missing VLAN provenance"
        );
        // The type bits must ride the REVERSE row (`case.4`, whose
        // decision is the one the gate inspects via `reverse_decision`);
        // `NatDecision::reverse` preserves them, so the reconstructed
        // forward decision carries them too. Setting them only on the
        // forward fixture (`case.2`) would leave the gate's row clear
        // and the cell green even with the conjunct deleted.
        case.4.nat.nat64 = nat64;
        case.4.nat.nptv6 = nptv6;
        // `NatDecision::reverse` maps reverse `rewrite_dst` -> forward
        // `rewrite_src` and reverse `rewrite_src` -> forward
        // `rewrite_dst`. For the reconstructed forward to be
        // source-only (decline requires `rewrite_dst: None`), the
        // reverse row must carry `rewrite_src: None` and
        // `rewrite_dst: Some(translated source)`. The production
        // reverse row instead carries both (its `rewrite_dst` is the
        // original client), which would reconstruct a composed
        // forward and let the destination validator revoke even with
        // the type conjunct deleted — masking the mutation.
        case.4.nat.rewrite_src = None;
        case.4.nat.rewrite_src_port = None;
        case.4.nat.rewrite_dst = Some("203.0.113.10".parse().expect("translated source"));
        case.4.nat.rewrite_dst_port = Some(45000);
        assert!(
            case.4.nat.nat64 == nat64 && case.4.nat.nptv6 == nptv6 && case.7 == Some(false),
            "{shape}: fixture must present typed row with dynamic provenance"
        );
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        let revocation = reverse_snat_hit_fabric_15958(&forwarding, &mut sessions, &case)
            .unwrap_or_else(|| {
                panic!(
                    "{shape}: typed row with dynamic provenance must still fail \
                     closed — only the NAT64/NPTv6 type conjunct excludes it (#15958)"
                )
            });
        assert!(revocation.canonical_key.is_none());
        assert!(matches!(
            revocation.reason,
            PolicyRevocationReason::StaleSourceNat
        ));
    }
 }

/// #15958 fold (2): the V2 synced-companion shape — scope `Some`,
/// `forward_ingress_vlan_id` `None` BY CONSTRUCTION
/// (`build_synced_session_entry` stamps scope at session_sync.rs:581
/// while hardcoding VLAN provenance `None` at :496, and reverse
/// synthesis stamps it only from an observed forward ingress, which a
/// fabric-admitted forward never has). This is the likely LIVE path:
/// it must decline like the scope-`None` shape, while the scoped
/// #13789 controls (provenance present) stay green.
#[test]
fn fabric_scoped_synced_companion_without_vlan_provenance_survives_15958() {
    let forwarding = reverse_snat_forwarding_13771(false);
    let mut case = reverse_snat_case_from_production_13771(&forwarding);
    case.5.forward_ingress_vlan_id = None;
    case.5.fabric_ingress = true;
    case.5.nat_scope_ifindex = Some(11);
    case.7 = Some(false);
    assert!(
        case.5.forward_ingress_vlan_id.is_none()
            && case.5.fabric_ingress
            && case.5.nat_scope_ifindex.is_some(),
        "fixture must be the V2 scoped synced-companion shape"
    );
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(
        reverse_snat_hit_fabric_15958(&forwarding, &mut sessions, &case).is_none(),
        "fabric scoped synced companion without VLAN provenance must survive (#15958 V2)"
    );
}

/// #15958 round 2 (Codex wire loss): a REAL HA-imported NPTv6 reverse row
/// does NOT carry the `nptv6` bit — admission mints no provenance for
/// NPTv6 (`source_nat_static` stays `None`), no BPF flag is stamped for
/// the bit, the Go V6 sync request has no field for it, and the Rust
/// import rebuild hardcodes `nptv6: false` (session_sync.rs:438-441).
/// This cell drives that exact production import path: a
/// `SessionSyncRequest` whose JSON has NO nptv6 datum (there is none to
/// send) → `build_synced_session_entry` → production reverse synthesis →
/// the revocation gate. The imported row must present
/// `nptv6 == false` + unknown provenance, and must still fail closed:
/// only the positive dynamic-provenance requirement keeps it out of the
/// decline. (Reverting the decline to `!= Some(true)` reds this cell.)
#[test]
fn ha_imported_nptv6_wire_shape_still_fails_closed_15958() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let mut req = imported_snat_request(0, true);
    // The V6 HA wire shape: an NPTv6 translation's addresses ride the
    // generic nat fields; there is no type bit anywhere on the request.
    req.addr_family = libc::AF_INET6 as u8;
    req.src_ip = "2001:db8::1".to_string();
    req.dst_ip = "2001:db8:1::1".to_string();
    req.nat_src_ip = "2001:db8:2::1".to_string();
    req.nat_src_port = 45000;
    let synced = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
        .expect("HA-imported NPTv6-shaped session must import");
    assert!(
        !synced.decision.nat.nptv6 && !synced.decision.nat.nat64,
        "import rebuild must leave both type bits false (the wire loss): {:?}",
        synced.decision.nat
    );
    assert_eq!(
        synced.source_nat_static, None,
        "wire provenance 0 must import as unknown, not dynamic"
    );
    assert!(
        synced.metadata.fabric_ingress && synced.metadata.forward_ingress_vlan_id.is_none(),
        "imported row must be the fabric provenance-less shape: {:?}",
        synced.metadata
    );
    // Production reverse synthesis, exactly as HA prewarm does.
    let ha_state = BTreeMap::new();
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        &imported_snat_forwarding(false),
        &ha_state,
        &Arc::new(crate::afxdp::ShardedNeighborMap::new()),
        &synced,
        0,
    )
    .expect("synced forward must synthesize a reverse companion");
    assert!(
        !reverse.decision.nat.nptv6 && reverse.source_nat_static.is_none(),
        "synthesized companion must keep the wire-lost shape: nat={:?} provenance={:?}",
        reverse.decision.nat,
        reverse.source_nat_static
    );
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        reverse.key.clone(),
        reverse.decision,
        reverse.metadata.clone(),
        reverse.origin,
        1_000_000,
        reverse.key.protocol,
        0x10,
    ));
    sessions.set_source_nat_static(&reverse.key, reverse.source_nat_static);
    let flow = SessionFlow {
        src_ip: reverse.key.src_ip,
        dst_ip: reverse.key.dst_ip,
        forward_key: reverse.key.clone(),
    };
    let revocation = source_nat_revocation_on_session_hit_with_ingress(
        &imported_snat_forwarding(false),
        &mut sessions,
        &reverse.key,
        &reverse.metadata.clone_without_policy_counter(),
        4,
        0,
        reverse.decision,
        &flow,
        reverse.origin,
        reverse.source_nat_static,
        None,
        1_000_000_000,
        None,
        false,
        None,
        None,
    )
    .unwrap_or_else(|| {
        panic!(
            "HA-imported NPTv6 (type bit lost on the wire, provenance unknown) \
             must still fail closed, not decline as plain dynamic SNAT"
        )
    });
    assert!(revocation.canonical_key.is_none());
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #15958 round 2 (Codex composed SNAT+DNAT): a companion-less fabric
/// row whose reconstructed forward decision carries BOTH rewrites must
/// NOT decline on source grounds alone — destination validity is judged
/// only inside `source_nat_translation_still_valid`, so declining here
/// would keep a withdrawn DNAT alive. The row must reach that validator
/// (here: no DNAT rule configured, so it revokes).
#[test]
fn fabric_composed_snat_dnat_without_vlan_provenance_fails_closed_15958() {
    let forwarding = reverse_snat_forwarding_13771(false);
    let mut case = reverse_snat_case_from_production_13771(&forwarding);
    case.5.forward_ingress_vlan_id = None;
    case.5.fabric_ingress = true;
    case.5.nat_scope_ifindex = None;
    case.7 = Some(false);
    // Composed forward: dynamic SNAT source + DNAT destination. The
    // reverse row carries the mirrored pair (its `rewrite_src` is the
    // DNAT half, its `rewrite_dst` the SNAT half the production
    // synthesis already stamped); reconstruction restores both.
    case.4.nat.rewrite_src = Some("10.0.0.10".parse().expect("DNAT destination"));
    case.4.nat.rewrite_src_port = Some(8443);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    let revocation = reverse_snat_hit_fabric_15958(&forwarding, &mut sessions, &case)
        .unwrap_or_else(|| {
            panic!(
                "composed DNAT+SNAT fabric row without VLAN provenance must not \
                 decline before destination validation"
            )
        });
    assert!(revocation.canonical_key.is_none());
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #15958 round 2 (Codex unknown provenance): a fabric row with a
/// `rewrite_src` but UNKNOWN (`None`) provenance — the legacy/static
/// shape — must keep the fail-close. Only positive dynamic provenance
/// (`Some(false)`) may decline.
#[test]
fn fabric_unknown_provenance_without_vlan_fails_closed_15958() {
    let forwarding = reverse_snat_forwarding_13771(false);
    let mut case = reverse_snat_case_from_production_13771(&forwarding);
    case.5.forward_ingress_vlan_id = None;
    case.5.fabric_ingress = true;
    case.5.nat_scope_ifindex = None;
    case.7 = None;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    let revocation = reverse_snat_hit_fabric_15958(&forwarding, &mut sessions, &case)
        .unwrap_or_else(|| {
            panic!("unknown-provenance fabric row must fail closed, not decline")
        });
    assert!(revocation.canonical_key.is_none());
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #15958 round 3 (older-peer adjudication): the REAL HA-import shape of
/// a plain dynamic-SNAT row sent by a pre-#12187 peer. Such a peer has
/// no `source_nat_provenance` field at all (additive, `serde(default)`
/// 0 = unknown), so `build_synced_session_entry` imports
/// `source_nat_static == None` while stamping the same fabric,
/// scope-carrying, VLAN-less metadata as a current peer. Its locally
/// synthesized reverse companion — installed WITHOUT the forward half,
/// the exact split-RG shape — must STILL fail closed here, and this is
/// NOT a regression introduced by #15958: on `origin/master` before
/// this PR the identical row reached the same `let Some(forward_ingress_
/// vlan_id) … else StaleSourceNat` arm (#13789) with no decline in
/// front of it, so it already revoked on its first fabric-arriving
/// packet. #15958 only ADDS a decline for positively-proven dynamic
/// rows (`Some(false)`); it does not change the fate of `None` rows.
/// Conversely, relaxing the decline to admit `None` would re-admit the
/// wire-lost NPTv6 shape proven above
/// (`ha_imported_nptv6_wire_shape_still_fails_closed_15958`), which is
/// indistinguishable from this row at import. Pre-#12187 peers also
/// predate the `SessionSyncWireVersion` 2→3 bump (#15140): a v2 peer is
/// outside the supported rolling-upgrade pairing for a v3 node
/// (`SessionSyncWireCompatible` refuses mismatched nonzero versions),
/// so no supported upgrade path creates this row at a current node —
/// the fail-close is pinned as the documented, pre-existing behavior
/// rather than stamped over at import (stamping would also mint
/// dynamic provenance for wire-lost NPTv6).
#[test]
fn ha_imported_legacy_dynamic_snat_without_provenance_fails_closed_15958() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    // Provenance 0: the field absent/zero exactly as a pre-#12187 peer
    // sends it. `imported_snat_request` carries a dynamic-shaped SNAT
    // translation (nat_src_ip set, no destination rewrite).
    let synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(0, true),
        &zones,
        0,
    )
    .expect("legacy dynamic SNAT session must import");
    assert_eq!(
        synced.source_nat_static, None,
        "wire provenance 0 must import as unknown, not be stamped dynamic"
    );
    assert!(
        synced.decision.nat.rewrite_src.is_some() && synced.decision.nat.rewrite_dst.is_none(),
        "legacy fixture must be plain source-only dynamic SNAT: {:?}",
        synced.decision.nat
    );
    assert!(
        synced.metadata.fabric_ingress && synced.metadata.forward_ingress_vlan_id.is_none(),
        "imported row must be the fabric provenance-less shape: {:?}",
        synced.metadata
    );
    // Production reverse synthesis, exactly as HA prewarm does.
    let ha_state = BTreeMap::new();
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        &imported_snat_forwarding(false),
        &ha_state,
        &Arc::new(crate::afxdp::ShardedNeighborMap::new()),
        &synced,
        0,
    )
    .expect("synced forward must synthesize a reverse companion");
    assert!(
        reverse.source_nat_static.is_none(),
        "synthesized companion must keep unknown provenance: {:?}",
        reverse.source_nat_static
    );
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        reverse.key.clone(),
        reverse.decision,
        reverse.metadata.clone(),
        reverse.origin,
        1_000_000,
        reverse.key.protocol,
        0x10,
    ));
    sessions.set_source_nat_static(&reverse.key, reverse.source_nat_static);
    let flow = SessionFlow {
        src_ip: reverse.key.src_ip,
        dst_ip: reverse.key.dst_ip,
        forward_key: reverse.key.clone(),
    };
    let revocation = source_nat_revocation_on_session_hit_with_ingress(
        &imported_snat_forwarding(false),
        &mut sessions,
        &reverse.key,
        &reverse.metadata.clone_without_policy_counter(),
        4,
        0,
        reverse.decision,
        &flow,
        reverse.origin,
        reverse.source_nat_static,
        None,
        1_000_000_000,
        None,
        false,
        None,
        None,
    )
    .unwrap_or_else(|| {
        panic!(
            "legacy (pre-#12187) provenance-unknown dynamic SNAT companion must \
             keep the pre-existing #13789 fail-close, not decline (#15958)"
        )
    });
    assert!(revocation.canonical_key.is_none());
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
 }

#[test]
fn reverse_without_companion_no_rewrite_missing_provenance_permitted_13910() {
    let forwarding = reverse_snat_forwarding_13771(false);
    let mut case = reverse_snat_case_from_production_13771(&forwarding);
    case.5.forward_ingress_vlan_id = None;
    assert!(case.5.forward_ingress_vlan_id.is_none());
    case.4.nat.rewrite_src = None;
    case.4.nat.rewrite_dst = None;
    case.4.nat.nat64 = false;
    case.4.nat.nptv6 = false;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(
        reverse_snat_hit_13652(&forwarding, &mut sessions, &case).is_none(),
        "untranslated reverse hit must pass through to the policy gate"
    );
}
#[test]
fn established_session_is_revoked_when_its_dnat_rule_is_withdrawn_13923() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let mut synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("HA session fixture");
    let translated_dst: IpAddr = "10.0.0.10".parse().expect("translated destination");
    synced.decision.nat.rewrite_dst = Some(translated_dst);
    synced.decision.nat.rewrite_dst_port = Some(8443);
    let key = synced.key.clone();
    let decision = synced.decision;
    let metadata = synced.metadata.clone();
    let origin = synced.origin;
    let source_nat_static = synced.source_nat_static;
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let rule = crate::protocol::DestinationNATRuleSnapshot {
        name: "web-forward".to_string(),
        destination_address: "198.51.100.1".to_string(),
        destination_port: 443,
        protocol: "tcp".to_string(),
        pool_address: "10.0.0.10".to_string(),
        pool_port: 8443,
        ..Default::default()
    };
    let mut configured = imported_snat_forwarding(false);
    configured.dnat_table =
        crate::nat::DnatTable::from_snapshots(&[rule], &crate::nat::NatCounterStore::default());
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(synced.into_session_install(1), false));
    assert!(
        source_nat_revocation_on_session_hit(
            &configured,
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_none(),
        "the session must survive while its port-forward still matches"
    );
    sessions.set_forwarding_revalidation_gen(2, 2);
    let withdrawn = imported_snat_forwarding(false);
    assert!(
        source_nat_revocation_on_session_hit(
            &withdrawn,
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_some(),
        "withdrawing the destination-NAT rule must revoke the established session"
    );
}
#[test]
fn companionless_reverse_dnat_hit_revokes_after_rule_withdrawal_13923() {
    let (
        forward_key,
        _,
        mut forward_decision,
        forward_metadata,
        _,
        mut reverse_metadata,
        origin,
        _,
    ) = reverse_snat_case_13652();
    forward_decision.nat.rewrite_src = None;
    forward_decision.nat.rewrite_src_port = None;
    forward_decision.nat.rewrite_dst = Some("10.0.0.10".parse().expect("server address"));
    forward_decision.nat.rewrite_dst_port = Some(8443);
    let reverse_key = crate::session::reverse_session_key(&forward_key, forward_decision.nat);
    let reverse_decision = SessionDecision {
        nat: forward_decision.nat.reverse(
            forward_key.src_ip,
            forward_key.dst_ip,
            forward_key.src_port,
            forward_key.dst_port,
        ),
        ..forward_decision
    };
    reverse_metadata.forward_ingress_vlan_id = Some(0);
    let case = (
        forward_key,
        reverse_key,
        forward_decision,
        forward_metadata,
        reverse_decision,
        reverse_metadata,
        origin,
        None,
    );
    let rule = crate::protocol::DestinationNATRuleSnapshot {
        name: "web-forward".to_string(),
        destination_address: "198.51.100.1".to_string(),
        destination_port: 443,
        protocol: "tcp".to_string(),
        pool_address: "10.0.0.10".to_string(),
        pool_port: 8443,
        ..Default::default()
    };
    let mut configured = imported_snat_forwarding(false);
    configured.dnat_table =
        crate::nat::DnatTable::from_snapshots(&[rule], &crate::nat::NatCounterStore::default());
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    assert!(
        reverse_snat_hit_13652(&configured, &mut sessions, &case).is_none(),
        "the reverse-only hit survives while its port-forward remains configured"
    );
    let withdrawn = imported_snat_forwarding(false);
    let revocation = reverse_snat_hit_13652(&withdrawn, &mut sessions, &case)
        .expect("a reverse-only DNAT hit must be revoked after the rule is withdrawn");
    assert!(
        revocation.canonical_key.is_none(),
        "sessionless revocation must not claim a forward row"
    );
}

// ---------------------------------------------------------------------------
// #14128: source-NAT revalidation on reverse-only sessions. Three bundled
// defects in the companion-less reverse reconstruction:
//   (a) `NatDecision::reverse` dropped `source_nat_icmp` (type/code), so a
//       PAT ICMP mapping reconstructed without type/code was misread as
//       portless and its translated identifier rejected;
//   (b) the reconstructed forward egress was the physical arrival ifindex,
//       not the logical VLAN unit `forwarding.egress` is keyed by, so
//       interface-SNAT on the logical unit was spuriously revoked;
//   (c) `source_nat_translation_matches` accepted a stored portless mapping
//       under a PAT rule when the ORIGINAL src_port fell in the pool range
//       (no-translation -> PAT laundering).
// ---------------------------------------------------------------------------

/// #14128 (a): companion-less reverse hit for an ICMP PAT flow. The forward
/// half is absent locally; the reverse row was synthesized from a forward
/// decision carrying `source_nat_icmp = (8,0)` (echo-request). Pre-fix the
/// double `reverse()` dropped the type/code and the validator took the
/// portless branch (`translated_src_port.is_none()` == false) -> false
/// `StaleSourceNat`. The typed pool rule (echo-request only) also pins that
/// the restored type/code actually reaches rule matching: a timestamp-only
/// rule must still revoke.
#[test]
fn reverse_only_icmp_pat_survives_revalidation_14128() {
    // Forward: 10.0.0.1 icmp-id 0x1234 -> 198.51.100.1, PAT to
    // 203.0.113.10 icmp-id 45000 under an echo-request pool rule.
    let forward_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: libc::IPPROTO_ICMP as u8,
        src_ip: "10.0.0.1".parse().expect("client"),
        dst_ip: "198.51.100.1".parse().expect("server"),
        src_port: 0x1234,
        dst_port: 0,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let forward_nat = NatDecision {
        rewrite_src: Some("203.0.113.10".parse().expect("pool address")),
        rewrite_src_port: Some(45_000),
        source_nat_icmp: Some((8, 0)),
        ..Default::default()
    };
    let forward_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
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
        nat: forward_nat,
        install_table_domain: 0,
        install_table_check: 0,
    };
    let forward_metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
    egress_zone: 2,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 11,
    ingress_vlan_id: 0,
    owner_rg_id: 1,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    forward_ingress_vlan_id: None,
    nat_scope_ifindex: None, };
    // Production reverse synthesis (also exercises the `reverse()` at
    // shared_ops/reverse_synth.rs, not just the revalidation one).
    let forward_match = crate::session::ForwardSessionMatch {
        key: forward_key.clone(),
        decision: forward_decision,
        metadata: SessionMetadata { forward_wire_alias_origin: false, ingress_ifindex: 11,
        ingress_vlan_id: 0,
        nat_scope_ifindex: None,
        ..forward_metadata.clone() },
        forwarding_generation: crate::session::ForwardingGenerationStamp::default(),
        aux: crate::session::SessionLookupAux {
            session_id: 0,
            source_nat_static: Some(false),
            leak_incarnation: 0,
        },
        synced_synthesis: false,
    };
    let mut forwarding = reverse_snat_forwarding_13771(true);
    forwarding.ifindex_unambiguous_zone_id.insert(11, 1);
    forwarding.ifindex_unambiguous_zone_id.insert(12, 2);
    // Replace the TCP-scoped pool with a typed ICMP PAT pool: echo-request
    // (8,0) only, pool 203.0.113.10, identifier range 45000..=45000.
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "icmp-pat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            match_applications: vec![crate::protocol::NatAppTermWire {
                protocol: 1,
                icmp_type: Some(8),
                icmp_code: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        }]);
    let reverse = crate::afxdp::shared_ops::build_reverse_session_from_forward_match(
        &forwarding,
        &BTreeMap::new(),
        &Arc::new(crate::afxdp::ShardedNeighborMap::new()),
        forward_match,
        0,
        0,
    );
    // The reverse decision must retain the forward type/code after the fix.
    assert_eq!(
        reverse.decision.nat.source_nat_icmp,
        Some((8, 0)),
        "reverse() must preserve source_nat_icmp (#14128)"
    );
    let reverse_key = crate::session::reverse_session_key(&forward_key, forward_nat);
    let case = (
        forward_key.clone(),
        reverse_key,
        forward_decision,
        forward_metadata,
        reverse.decision,
        reverse.metadata,
        SessionOrigin::SyncImport,
        reverse.aux.source_nat_static,
    );
    // Only the reverse row is installed locally — the forward half is absent,
    // so the hit takes the NoLocalEntry reconstruction.
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    sessions.set_source_nat_static(&case.1, case.7);
    assert!(
        reverse_snat_hit_13652(&forwarding, &mut sessions, &case).is_none(),
        "unchanged ICMP PAT must survive a companion-less reverse hit (#14128)"
    );
    // Typed control: a rule for a DIFFERENT ICMP type (timestamp 13,0) must
    // not validate the echo mapping — the restored type/code is load-bearing,
    // not a blanket ICMP pass.
    let mut other_type = forwarding.clone();
    other_type.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "icmp-other-type".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            match_applications: vec![crate::protocol::NatAppTermWire {
                protocol: 1,
                icmp_type: Some(13),
                icmp_code: Some(0),
                ..Default::default()
            }],
            ..Default::default()
        }]);
    let revocation = reverse_snat_hit_13652(&other_type, &mut sessions, &case)
        .expect("a different-type ICMP rule must revoke the echo PAT mapping");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #14128 (b): companion-less reverse hit arriving on a VLAN trunk. The WAN
/// egress is logical unit 13 (VLAN 50 on physical parent 12) whose primary
/// address is the interface-SNAT address; the parent row 12 carries a
/// DIFFERENT address. Pre-fix the reconstruction keyed `forwarding.egress`
/// on the physical arrival ifindex (12) and compared against the parent's
/// address -> false `StaleSourceNat`. The parent address must NOT validate:
/// only the logical unit's address expresses the interface translation.
#[test]
fn reverse_only_vlan_interface_snat_survives_14128() {
    let mut forwarding = reverse_snat_forwarding_13771(false);
    // WAN trunk: physical parent 12 (bind), logical unit 13 on VLAN 50.
    forwarding.egress.insert(
        13,
        EgressInterface {
            bind_ifindex: 12,
            vlan_id: 50,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some("203.0.113.10".parse().expect("logical WAN IPv4")),
            primary_v6: None,
        },
    );
    forwarding
        .egress
        .get_mut(&12)
        .expect("WAN parent")
        .primary_v4 = Some("198.51.100.254".parse().expect("parent WAN IPv4"));
    forwarding.ingress_logical_ifindex.insert((12, 50), 13);
    // Interface-SNAT rule (unchanged): translate to the egress interface's
    // own address — the logical unit's 203.0.113.10, not the parent's.
    let case = reverse_snat_case_from_production_13771(&forwarding);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    // The reply arrives on the physical parent with VLAN 50.
    let flow = SessionFlow {
        src_ip: case.1.src_ip,
        dst_ip: case.1.dst_ip,
        forward_key: case.1.clone(),
    };
    // #20303: production synthesized reverse rows store `ingress_vlan_id == 0`
    // (`reverse_synth.rs`); keep the stored metadata unmodified and supply the
    // tagged WAN arrival VLAN solely via the `arrival_ingress_vlan_id` argument.
    let observed_metadata = case.5.clone_without_policy_counter();
    assert_eq!(observed_metadata.ingress_vlan_id, 0);
    assert!(
        source_nat_revocation_on_session_hit_with_ingress(
            &forwarding,
            &mut sessions,
            &case.1,
            &observed_metadata,
            12,
            50,
            case.4,
            &flow,
            case.6,
            case.7,
            None,
            1_000_000_000,
            None,
            false,
            None,
            None,
        )
        .is_none(),
        "interface-SNAT on logical VLAN unit 13 must survive a companion-less reverse hit (#14128)"
    );
    // Anti-laundering control: if the logical unit's address changes so the
    // stored translation is no longer the interface address, the same hit
    // must revoke — logical resolution must not become a blanket pass.
    let mut changed = forwarding.clone();
    changed.egress.get_mut(&13).expect("logical WAN").primary_v4 =
        Some("203.0.113.99".parse().expect("changed logical IPv4"));
    assert!(
        source_nat_revocation_on_session_hit_with_ingress(
            &changed,
            &mut sessions,
            &case.1,
            &observed_metadata,
            12,
            50,
            case.4,
            &flow,
            case.6,
            case.7,
            None,
            1_000_000_000,
            None,
            false,
            None,
            None,
        )
        .is_some(),
        "a logical-unit address change must revoke the stale interface translation"
    );
}

/// #14128 (c): translation-provenance invariant at the validator. A session
/// installed under `port no-translation` (address-only, no translated port,
/// original src_port inside the pool range) must NOT survive a reconfigure
/// to PAT: the PAT rule never allocated that mapping. Pre-fix the
/// `translated_src_port.map_or(contains(&src_port))` fallback accepted it.
/// The genuine no-translation rule must still validate the same mapping,
/// and a real PAT mapping (translated port in range) must still validate.
#[test]
fn source_nat_translation_matches_no_translation_to_pat_revokes_14128() {
    let pat_rules = crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
        name: "pat".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["10.0.0.1/32".to_string()],
        pool_addresses: vec!["203.0.113.10/32".to_string()],
        port_low: 40_000,
        port_high: 50_000,
        ..Default::default()
    }]);
    let mut no_translation = pat_rules.clone();
    no_translation[0].no_translation = true;
    let src: IpAddr = "10.0.0.1".parse().expect("src");
    let dst: IpAddr = "198.51.100.1".parse().expect("dst");
    let translated: IpAddr = "203.0.113.10".parse().expect("translated");
    // Address-only mapping: original port 45000 (inside the PAT range),
    // no translated port — installed under `port no-translation`.
    assert!(
        crate::nat::source_nat_translation_matches(
            &no_translation,
            &crate::nat::NatScopeCtx::default(),
            "lan",
            "wan",
            src,
            dst,
            6,
            45_000,
            443,
            None,
            translated,
            None,
            None,
            None,
        ),
        "the address-only mapping must validate under its own no-translation rule"
    );
    assert!(
        !crate::nat::source_nat_translation_matches(
            &pat_rules,
            &crate::nat::NatScopeCtx::default(),
            "lan",
            "wan",
            src,
            dst,
            6,
            45_000,
            443,
            None,
            translated,
            None,
            None,
            None,
        ),
        "a portless mapping must not be laundered by a PAT rule via the original src_port (#14128)"
    );
    // Real PAT mapping still validates; out-of-range translated port does not.
    assert!(crate::nat::source_nat_translation_matches(
        &pat_rules,
        &crate::nat::NatScopeCtx::default(),
        "lan",
        "wan",
        src,
        dst,
        6,
        45_000,
        443,
        None,
        translated,
        Some(46_000),
        None,
        None,
    ));
    assert!(!crate::nat::source_nat_translation_matches(
        &pat_rules,
        &crate::nat::NatScopeCtx::default(),
        "lan",
        "wan",
        src,
        dst,
        6,
        45_000,
        443,
        None,
        translated,
        Some(60_000),
        None,
        None,
    ));
    // ICMP PAT without reconstructed type/code: the translated identifier
    // alone (in range) must validate — this is the (a) mechanism at the
    // validator level, independent of `NatDecision::reverse`.
    assert!(crate::nat::source_nat_translation_matches(
        &pat_rules,
        &crate::nat::NatScopeCtx::default(),
        "lan",
        "wan",
        src,
        dst,
        libc::IPPROTO_ICMP as u8,
        0x1234,
        0,
        None,
        translated,
        Some(45_000),
        None,
        None,
    ));
    // A PAT-typed stored port under a no-translation rule must not validate
    // (the inverse reconfigure direction stays fail-closed).
    assert!(!crate::nat::source_nat_translation_matches(
        &no_translation,
        &crate::nat::NatScopeCtx::default(),
        "lan",
        "wan",
        src,
        dst,
        6,
        45_000,
        443,
        None,
        translated,
        Some(46_000),
        None,
        None,
    ));
}

// ---------------------------------------------------------------------------
// #14315: destination/source NAT revalidation must not bypass NPTv6 or
// non-TCP/UDP translations, must keep live Persistent-NAT inbound bindings,
// and must stay read-only w.r.t. per-rule hit counters.
// ---------------------------------------------------------------------------

const NOW_14315: u64 = 1_000_000_000;

fn meta_14315(ingress_zone: u32, egress_zone: u32) -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone,
    egress_zone,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    owner_rg_id: 1,
    fabric_ingress: true,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    forward_ingress_vlan_id: None,
    nat_scope_ifindex: None, }
}

fn key_14315(protocol: u8, src: &str, dst: &str, src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: if src.contains(':') {
            libc::AF_INET6 as u8
        } else {
            libc::AF_INET as u8
        },
        protocol,
        src_ip: src.parse().expect("src ip"),
        dst_ip: dst.parse().expect("dst ip"),
        src_port,
        dst_port,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    }
}

fn decision_14315(nat: NatDecision) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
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
        nat,
        install_table_domain: 0,
        install_table_check: 0,
    }
}

/// (a1) A withdrawn ICMP DNAT rule must revoke: pre-fix the
/// `!has_l4_ports` early return kept every ICMP/GRE/ESP translation alive.
#[test]
fn withdrawn_icmp_dnat_revokes_14315() {
    let key = key_14315(
        libc::IPPROTO_ICMP as u8,
        "198.51.100.9",
        "203.0.113.7",
        0x1234,
        0,
    );
    let decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.0.7".parse().expect("internal")),
        ..NatDecision::default()
    });
    let metadata = meta_14315(2, 1);
    let rule = crate::protocol::DestinationNATRuleSnapshot {
        name: "icmp-forward".to_string(),
        destination_address: "203.0.113.7".to_string(),
        pool_address: "10.0.0.7".to_string(),
        ..Default::default()
    };
    let mut configured = ForwardingState::default();
    configured.dnat_table =
        crate::nat::DnatTable::from_snapshots(&[rule], &crate::nat::NatCounterStore::default());
    assert!(
        destination_nat_translation_still_valid(
            &configured,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            None,
            false
        ),
        "ICMP DNAT session must validate while its rule exists"
    );
    let withdrawn = ForwardingState::default();
    assert!(
        !destination_nat_translation_still_valid(
            &withdrawn, &decision, &metadata, &key, NOW_14315, None,
            false
        ),
        "withdrawing the ICMP DNAT rule must invalidate the session (#14315)"
    );
}

/// #15791: an ICMP-application DNAT rule (match_icmp_type=8, echo-request)
/// must survive revalidation when the hitting packet carries its real
/// (8,0) selector, and must NOT validate for a different type (13) or
/// for the old hardcoded None. RED pre-fix: the lookup passed None, so
/// the type-constrained entry never matched and the session revoked.
#[test]
fn icmp_application_dnat_survives_revalidation_15791() {
    let key = key_14315(
        libc::IPPROTO_ICMP as u8,
        "198.51.100.9",
        "203.0.113.7",
        0x1234,
        0,
    );
    let decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.0.7".parse().expect("internal")),
        ..NatDecision::default()
    });
    let metadata = meta_14315(2, 1);
    let rule = crate::protocol::DestinationNATRuleSnapshot {
        name: "icmp-ping-forward".to_string(),
        destination_address: "203.0.113.7".to_string(),
        pool_address: "10.0.0.7".to_string(),
        protocol: "icmp".to_string(),
        match_icmp_type: Some(8),
        match_icmp_code: Some(0),
        ..Default::default()
    };
    let mut configured = ForwardingState::default();
    configured.dnat_table =
        crate::nat::DnatTable::from_snapshots(&[rule], &crate::nat::NatCounterStore::default());
    assert!(
        destination_nat_translation_still_valid(
            &configured,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            Some((8, 0)),
            false
        ),
        "ICMP echo DNAT session must validate with its real (8,0) selector (#15791)"
    );
    assert!(
        !destination_nat_translation_still_valid(
            &configured,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            None,
            false
        ),
        "type-constrained DNAT must fail closed for None (the pre-fix hardcoded value)"
    );
    assert!(
        !destination_nat_translation_still_valid(
            &configured,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            Some((13, 0)),
            false
        ),
        "type-constrained DNAT must not validate for a different ICMP type"
    );
}

/// #15791: revalidation must agree with admission on persistent-vs-dnat
/// precedence (static -> persistent -> dnat). A live persistent binding
/// and a DNAT rule both claim the same public tuple but translate to
/// different internals; admission picks persistent first, so a session
/// admitted via persistent must stay valid and a session whose stored
/// translation equals only the DNAT result must NOT be laundered by
/// persistent taking precedence. RED pre-fix: dnat was checked before
/// persistent, so the persistent-admitted session was revoked.
#[test]
fn persistent_precedes_dnat_in_revalidation_15791() {
    let mut forwarding = ForwardingState::default();
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "persistent-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "persistent-pool".to_string(),
            pool_addresses: vec!["203.0.113.10".to_string()],
            port_low: 40000,
            port_high: 40010,
            persistent_nat: true,
            persistent_nat_permit_any_remote_host: true,
            persistent_nat_inactivity_timeout: 300,
            ..Default::default()
        }]);
    // Mint the persistent binding exactly as an outbound flow would.
    let mut counter = None;
    let outbound = match crate::nat::match_source_nat_result_for_tuple(
        &crate::nat::InterfaceNatAllocators::default(),
        &forwarding.source_nat_rules,
        &crate::nat::NatScopeCtx::default(),
        "lan",
        "wan",
        "10.0.1.100".parse().expect("internal host"),
        "8.8.8.8".parse().expect("remote"),
        Some(6),
        12345,
        53,
        None,
        None,
        NOW_14315,
        false,
        false,
        crate::nat::NatHolder::Untracked,
        &mut counter,
    ) {
        crate::nat::SourceNatLookup::Matched(decision) => decision,
        other => panic!("expected matched persistent SNAT, got {other:?}"),
    };
    let public_ip = outbound.rewrite_src.expect("translated src");
    let public_port = outbound.rewrite_src_port.expect("translated port");
    // A DNAT rule claiming the SAME public tuple (addr+port) to a
    // DIFFERENT internal host:port. Admission evaluates persistent
    // before dnat, so this rule is shadowed for this tuple.
    forwarding.dnat_table = crate::nat::DnatTable::from_snapshots(
        &[crate::protocol::DestinationNATRuleSnapshot {
            name: "shadowed-web-forward".to_string(),
            destination_address: public_ip.to_string(),
            destination_port: public_port,
            protocol: "tcp".to_string(),
            pool_address: "10.0.9.9".to_string(),
            pool_port: 9999,
            ..Default::default()
        }],
        &crate::nat::NatCounterStore::default(),
    );
    let in_key = key_14315(6, "8.8.8.8", &public_ip.to_string(), 53, public_port);
    let metadata = meta_14315(2, 1);
    // Session admitted via persistent (admission order): must stay valid.
    let persistent_decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.1.100".parse().expect("internal host")),
        rewrite_dst_port: Some(12345),
        ..NatDecision::default()
    });
    assert!(
        destination_nat_translation_still_valid(
            &forwarding,
            &persistent_decision,
            &metadata,
            &in_key,
            NOW_14315 + 1,
            None,
            false
        ),
        "persistent-admitted session must survive revalidation (persistent precedes dnat, #15791)"
    );
    // Stored translation equal to only the shadowed DNAT result: with
    // persistent first, revalidation resolves to the persistent target
    // and this must NOT validate (miss and hit paths agree).
    let dnat_only_decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.9.9".parse().expect("dnat host")),
        rewrite_dst_port: Some(9999),
        ..NatDecision::default()
    });
    assert!(
        !destination_nat_translation_still_valid(
            &forwarding,
            &dnat_only_decision,
            &metadata,
            &in_key,
            NOW_14315 + 1,
            None,
            false
        ),
        "shadowed DNAT translation must not validate when persistent precedes it (#15791)"
    );
}

/// (a2) Same for a GRE static-NAT (whole-address) mapping.
#[test]
fn withdrawn_gre_static_nat_revokes_14315() {
    let key = key_14315(libc::IPPROTO_GRE as u8, "198.51.100.9", "203.0.113.8", 0, 0);
    let decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.0.8".parse().expect("internal")),
        ..NatDecision::default()
    });
    let metadata = meta_14315(2, 1);
    let mut configured = ForwardingState::default();
    configured.static_nat = crate::nat::StaticNatTable::from_snapshots(
        &[crate::protocol::StaticNATRuleSnapshot {
            name: "gre-static".to_string(),
            external_ip: "203.0.113.8".to_string(),
            internal_ip: "10.0.0.8".to_string(),
            ..Default::default()
        }],
        &crate::nat::NatCounterStore::default(),
    );
    assert!(
        destination_nat_translation_still_valid(
            &configured,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            None,
            false
        ),
        "GRE static-NAT session must validate while its rule exists"
    );
    let withdrawn = ForwardingState::default();
    assert!(
        !destination_nat_translation_still_valid(
            &withdrawn, &decision, &metadata, &key, NOW_14315, None,
            false
        ),
        "withdrawing the GRE static-NAT rule must invalidate the session (#14315)"
    );
}

fn nptv6_forwarding_14315() -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    forwarding.nptv6 =
        crate::nptv6::Nptv6State::from_snapshots(&[crate::protocol::Nptv6RuleSnapshot {
            name: "npt".to_string(),
            internal_prefix: "fd00:1::/48".to_string(),
            external_prefix: "2001:db8:1::/48".to_string(),
            ..Default::default()
        }]);
    forwarding
}

/// (a3) A withdrawn NPTv6 prefix rule must revoke both directions.
#[test]
fn withdrawn_nptv6_prefix_revokes_14315() {
    let configured = nptv6_forwarding_14315();
    let withdrawn = ForwardingState::default();
    // Inbound: wire dst in external prefix -> internal.
    let mut internal = "2001:db8:1::1234"
        .parse::<std::net::Ipv6Addr>()
        .expect("v6");
    assert_eq!(configured.nptv6.translate_inbound_result(&mut internal, ""), crate::nptv6::Nptv6Translation::Translated);
    let in_key = key_14315(6, "2001:db8:9::1", "2001:db8:1::1234", 40000, 443);
    let in_decision = decision_14315(NatDecision {
        rewrite_dst: Some(IpAddr::V6(internal)),
        nptv6: true,
        ..NatDecision::default()
    });
    let metadata = meta_14315(2, 1);
    assert!(
        destination_nat_translation_still_valid(
            &configured,
            &in_decision,
            &metadata,
            &in_key,
            NOW_14315,
            None,
            false
        ),
        "NPTv6 inbound session must validate while its prefix rule exists"
    );
    assert!(
        !destination_nat_translation_still_valid(
            &withdrawn,
            &in_decision,
            &metadata,
            &in_key,
            NOW_14315,
            None,
            false
        ),
        "withdrawing the NPTv6 prefix must invalidate the inbound session (#14315)"
    );
    // Outbound: internal src -> external.
    let mut external = "fd00:1::1234".parse::<std::net::Ipv6Addr>().expect("v6");
    assert_eq!(configured.nptv6.translate_outbound_result(&mut external, ""), crate::nptv6::Nptv6Translation::Translated);
    let out_key = key_14315(6, "fd00:1::1234", "2001:db8:9::1", 40000, 443);
    let out_decision = decision_14315(NatDecision {
        rewrite_src: Some(IpAddr::V6(external)),
        nptv6: true,
        ..NatDecision::default()
    });
    let (valid, _, _) = source_nat_translation_still_valid(
        &configured,
        &out_decision,
        &metadata,
        &out_key,
        None,
        NOW_14315,
        None,
        false,
    );
    assert!(
        valid,
        "NPTv6 outbound session must validate while its prefix rule exists"
    );
    let (valid, _, _) = source_nat_translation_still_valid(
        &withdrawn,
        &out_decision,
        &metadata,
        &out_key,
        None,
        NOW_14315,
        None,
        false,
    );
    assert!(
        !valid,
        "withdrawing the NPTv6 prefix must invalidate the outbound session (#14315)"
    );
}

/// (b) An inbound Persistent-NAT session (no static/DNAT entry) stays valid
/// while its binding lives in the pool allocator, and revokes once the
/// persistent rule (and thus its allocator) is withdrawn.
#[test]
fn persistent_nat_inbound_survives_revalidation_14315() {
    let mut forwarding = ForwardingState::default();
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "persistent-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "persistent-pool".to_string(),
            pool_addresses: vec!["203.0.113.10".to_string()],
            port_low: 40000,
            port_high: 40010,
            persistent_nat: true,
            persistent_nat_permit_any_remote_host: true,
            persistent_nat_inactivity_timeout: 300,
            ..Default::default()
        }]);
    // Mint the binding exactly as an outbound flow would.
    let mut counter = None;
    let outbound = match crate::nat::match_source_nat_result_for_tuple(
        &crate::nat::InterfaceNatAllocators::default(),
        &forwarding.source_nat_rules,
        &crate::nat::NatScopeCtx::default(),
        "lan",
        "wan",
        "10.0.1.100".parse().expect("internal host"),
        "8.8.8.8".parse().expect("remote"),
        Some(6),
        12345,
        53,
        None,
        None,
        NOW_14315,
        false,
        false,
        crate::nat::NatHolder::Untracked,
        &mut counter,
    ) {
        crate::nat::SourceNatLookup::Matched(decision) => decision,
        other => panic!("expected matched persistent SNAT, got {other:?}"),
    };
    let public_ip = outbound.rewrite_src.expect("translated src");
    let public_port = outbound.rewrite_src_port.expect("translated port");
    // Unsolicited inbound packet to the persistent binding.
    let in_key = key_14315(6, "8.8.8.8", &public_ip.to_string(), 53, public_port);
    // Admission would use dst_port = public_port; the inbound flow key carries
    // it as dst_port, and the remote as src.
    let in_key = SessionKey {
        dst_port: public_port,
        ..in_key
    };
    let in_decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.1.100".parse().expect("internal host")),
        rewrite_dst_port: Some(12345),
        ..NatDecision::default()
    });
    let metadata = meta_14315(2, 1);
    assert!(
        destination_nat_translation_still_valid(
            &forwarding,
            &in_decision,
            &metadata,
            &in_key,
            NOW_14315 + 1,
            None,
            false
        ),
        "live Persistent-NAT inbound binding must survive revalidation (#14315)"
    );
    let withdrawn = ForwardingState::default();
    assert!(
        !destination_nat_translation_still_valid(
            &withdrawn,
            &in_decision,
            &metadata,
            &in_key,
            NOW_14315 + 1,
            None,
            false
        ),
        "withdrawing the persistent rule must invalidate the inbound binding (#14315)"
    );
}

/// (b2) #14802/#14322: revalidation must thread the real zone pair into
/// `persistent_inbound_lookup`, not empty (unscoped) strings. Two rules
/// share ONE pool/allocator: `trust->dmz` mints an `any-remote-host`
/// grant, `trust->wan` is strict (`target-host-port`). An inbound session
/// arriving on `wan` from an arbitrary remote must NOT validate on the dmz
/// grant (empty args would admit any bucket and keep it alive), while the
/// same tuple arriving on `dmz` must validate. The outbound mint below
/// runs under zones (trust->dmz) that differ from the revalidation
/// fixture metadata (ingress zone 2 = wan), so the allocator's grant is
/// scoped (trust,dmz) and only a correctly-threaded (trust,wan) lookup
/// misses it.
#[test]
fn persistent_nat_cross_zone_grant_does_not_validate_revalidation_14802() {
    let mut forwarding = ForwardingState::default();
    forwarding.zone_id_to_name.insert(1, "trust".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    forwarding.zone_id_to_name.insert(3, "dmz".to_string());
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[
        crate::protocol::SourceNATRuleSnapshot {
            name: "dmz-any".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "dmz".to_string(),
            source_addresses: vec!["10.0.0.0/24".to_string()],
            pool_name: "shared".to_string(),
            pool_addresses: vec!["203.0.113.10".to_string()],
            port_low: 40000,
            port_high: 40010,
            persistent_nat: true,
            persistent_nat_permit: "any-remote-host".to_string(),
            persistent_nat_inactivity_timeout: 300,
            ..Default::default()
        },
        crate::protocol::SourceNATRuleSnapshot {
            name: "wan-strict".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.0.0/24".to_string()],
            pool_name: "shared".to_string(),
            pool_addresses: vec!["203.0.113.10".to_string()],
            port_low: 40000,
            port_high: 40010,
            persistent_nat: true,
            persistent_nat_permit: "target-host-port".to_string(),
            persistent_nat_inactivity_timeout: 300,
            ..Default::default()
        },
    ]);
    assert_eq!(
        forwarding.source_nat_rules.len(),
        2,
        "fixture: both shared-pool rules must parse"
    );
    // Mint the binding via trust->dmz (any-remote-host grant).
    let mut counter = None;
    let outbound = match crate::nat::match_source_nat_result_for_tuple(
        &crate::nat::InterfaceNatAllocators::default(),
        &forwarding.source_nat_rules,
        &crate::nat::NatScopeCtx::default(),
        "trust",
        "dmz",
        "10.0.0.5".parse().expect("internal host"),
        "198.51.100.30".parse().expect("dmz remote"),
        Some(6),
        12345,
        443,
        None,
        None,
        NOW_14315,
        false,
        false,
        crate::nat::NatHolder::Untracked,
        &mut counter,
    ) {
        crate::nat::SourceNatLookup::Matched(decision) => decision,
        other => panic!("expected matched persistent SNAT via dmz, got {other:?}"),
    };
    let public_ip = outbound.rewrite_src.expect("translated src");
    let public_port = outbound.rewrite_src_port.expect("translated port");
    // Unsolicited inbound from an arbitrary remote to the shared tuple.
    let in_key = key_14315(6, "203.0.113.99", &public_ip.to_string(), 9999, public_port);
    let in_decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.0.5".parse().expect("internal host")),
        rewrite_dst_port: Some(12345),
        ..NatDecision::default()
    });
    // Arriving on wan (zone 2): the dmz any-remote grant must NOT validate.
    let wan_metadata = meta_14315(2, 1);
    assert!(
        !destination_nat_translation_still_valid(
            &forwarding,
            &in_decision,
            &wan_metadata,
            &in_key,
            NOW_14315 + 1,
            None,
            false
        ),
        "dmz any-remote-host grant must not keep a wan-arriving session alive (#14802/#14322)"
    );
    // Arriving on dmz (zone 3): its own grant validates the same tuple.
    let dmz_metadata = meta_14315(3, 1);
    assert!(
        destination_nat_translation_still_valid(
            &forwarding,
            &in_decision,
            &dmz_metadata,
            &in_key,
            NOW_14315 + 1,
            None,
            false
        ),
        "dmz-arriving session must validate on its own any-remote-host grant (#14802)"
    );
}

/// (c) Revalidation is read-only: TCP DNAT + static SNAT revalidation leaves
/// every per-rule hit counter unchanged.
#[test]
fn revalidation_leaves_nat_rule_counters_unchanged_14315() {
    let store = crate::nat::NatCounterStore::default();
    let mut forwarding = ForwardingState::default();
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    forwarding.egress.insert(
        12,
        EgressInterface {
            bind_ifindex: 12,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some("203.0.113.254".parse().expect("egress")),
            primary_v6: None,
        },
    );
    forwarding.dnat_table = crate::nat::DnatTable::from_snapshots(
        &[crate::protocol::DestinationNATRuleSnapshot {
            name: "web-forward".to_string(),
            counter_id: 77,
            destination_address: "198.51.100.1".to_string(),
            destination_port: 443,
            protocol: "tcp".to_string(),
            pool_address: "10.0.0.10".to_string(),
            pool_port: 8443,
            ..Default::default()
        }],
        &store,
    );
    forwarding.static_nat = crate::nat::StaticNatTable::from_snapshots(
        &[crate::protocol::StaticNATRuleSnapshot {
            name: "static-snat".to_string(),
            counter_id: 78,
            from_zone: "wan".to_string(),
            external_ip: "203.0.113.10".to_string(),
            internal_ip: "10.0.0.1".to_string(),
            ..Default::default()
        }],
        &store,
    );
    let before = store.snapshots();
    // TCP DNAT session.
    let dnat_key = key_14315(6, "198.51.100.9", "198.51.100.1", 40000, 443);
    let dnat_decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.0.10".parse().expect("server")),
        rewrite_dst_port: Some(8443),
        ..NatDecision::default()
    });
    let metadata = meta_14315(2, 1);
    assert!(destination_nat_translation_still_valid(
        &forwarding,
        &dnat_decision,
        &metadata,
        &dnat_key,
        NOW_14315,
        None,
            false
    ));
    // Static SNAT session (also exercises the static destination branch).
    // Forward direction is lan -> wan; the validator resolves the zone pair
    // from the recorded zones on this fabric-ingress fixture.
    let snat_key = key_14315(6, "10.0.0.1", "198.51.100.1", 443, 443);
    let snat_decision = decision_14315(NatDecision {
        rewrite_src: Some("203.0.113.10".parse().expect("external")),
        ..NatDecision::default()
    });
    let snat_metadata = meta_14315(1, 2);
    let (valid, _, _) = source_nat_translation_still_valid(
        &forwarding,
        &snat_decision,
        &snat_metadata,
        &snat_key,
        Some(true),
        NOW_14315,
        None,
        false,
    );
    assert!(
        valid,
        "static SNAT session must validate while its rule exists"
    );
    let after = store.snapshots();
    assert_eq!(before.len(), after.len(), "counter row set must not change");
    for (b, a) in before.iter().zip(after.iter()) {
        assert_eq!(
            (b.packets, b.bytes),
            (a.packets, a.bytes),
            "revalidation must not increment NAT rule counter {} (#14315)",
            b.counter_id
        );
    }
}

/// #14941 fixture: lan (24) <-> wan (12, egress ifindex 12) with a
/// dmz (26) reply-egress. Zones lan=1, wan=2, dmz=7 (`policy_deny_snapshot`).
/// The forward flow 10.0.0.1:12345 -> 8.8.8.8:443 egresses wan; its reply
/// 8.8.8.8:443 -> 10.0.0.1:12345 egresses lan. Both routes resolve, so a
/// stale reverse hit re-resolves to a locally-forwarding LAN route —
/// exactly the shape that flipped `reverse.ingress_zone` WAN->LAN.
fn reverse_revalidation_forwarding_14941() -> ForwardingState {
    let mut snapshot = crate::afxdp::test_fixtures::policy_deny_snapshot();
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "reth2.0".to_string(),
        zone: "dmz".to_string(),
        egress_zone: "dmz".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: 26,
        hardware_addr: "02:bf:72:02:00:1a".to_string(),
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.0.0.254/24".to_string(),
            scope: 0,
        ..Default::default()
    }],
        ..Default::default()
    });
    snapshot.routes = vec![
        crate::RouteSnapshot {
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "8.8.8.8/32".to_string(),
            next_hops: vec!["172.16.80.1@reth0.80".to_string()],
            ..Default::default()
        },
        crate::RouteSnapshot {
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "10.0.0.0/24".to_string(),
            next_hops: vec!["10.0.0.254@reth2.0".to_string()],
            ..Default::default()
        },
    ];
    snapshot.neighbors = vec![
        crate::NeighborSnapshot {
            interface: "reth0.80".to_string(),
            ifindex: 12,
            family: "inet".to_string(),
            ip: "172.16.80.1".to_string(),
            mac: "00:aa:bb:cc:dd:12".to_string(),
            state: "reachable".to_string(),
            ..Default::default()
        },
        crate::NeighborSnapshot {
            interface: "reth2.0".to_string(),
            ifindex: 26,
            family: "inet".to_string(),
            ip: "10.0.0.254".to_string(),
            mac: "00:aa:bb:cc:dd:1a".to_string(),
            state: "reachable".to_string(),
            ..Default::default()
        },
    ];
    crate::afxdp::forwarding_build::build_forwarding_state(&snapshot)
}

fn key_14941(src: &str, dst: &str, src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: src.parse().expect("src IPv4"),
        dst_ip: dst.parse().expect("dst IPv4"),
        src_port,
        dst_port,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    }
}

fn pair_14941(
    sessions: &mut SessionTable,
) -> (SessionKey, SessionKey, SessionMetadata, SessionMetadata) {
    let forward = key_14941("10.0.0.1", "8.8.8.8", 12345, 443);
    let reverse = crate::session::reverse_session_key(&forward, NatDecision::default());
    let fwd_meta = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: crate::test_zone_ids::TEST_LAN_ZONE_ID,
    egress_zone: crate::test_zone_ids::TEST_WAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 24,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: 1,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, };
    let mut rev_meta = fwd_meta.clone();
    rev_meta.is_reverse = true;
    rev_meta.ingress_zone = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    rev_meta.egress_zone = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    rev_meta.ingress_ifindex = 0;
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some("172.16.80.1".parse().expect("WAN gateway")),
            neighbor_mac: Some([0, 0xaa, 0xbb, 0xcc, 0xdd, 0x12]),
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
    let mut rev_decision = decision;
    rev_decision.resolution.egress_ifindex = 24;
    rev_decision.resolution.tx_ifindex = 24;
    rev_decision.resolution.next_hop = Some("10.0.0.1".parse().expect("client"));
    assert!(sessions.install_with_protocol_with_origin(
        forward.clone(),
        decision,
        fwd_meta.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000_000,
        6,
        0x12,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        reverse.clone(),
        rev_decision,
        rev_meta.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000_000,
        6,
        0x12,
    ));
    (forward, reverse, fwd_meta, rev_meta)
}

/// #14941: the mapping is direction-relative. Forward hits pass the
/// resolved zone through; reverse hits never let their resolved zone
/// (the forward ingress leg) become the forward egress.
#[test]
fn forward_egress_zone_mapping_is_direction_relative_14941() {
    use crate::afxdp::shared_ops::{ForwardEgressZone, forward_egress_zone_for_hit};
    let lan = crate::test_zone_ids::TEST_LAN_ZONE_ID;
    let wan = crate::test_zone_ids::TEST_WAN_ZONE_ID;
    assert_eq!(
        forward_egress_zone_for_hit(false, Some(wan), wan),
        ForwardEgressZone::Zone(wan),
        "forward hit: resolved zone is the forward egress"
    );
    assert_eq!(
        forward_egress_zone_for_hit(false, None, wan),
        ForwardEgressZone::Preserve,
        "forward hit with a terminal route preserves the recorded pair"
    );
    assert_eq!(
        forward_egress_zone_for_hit(true, Some(lan), wan),
        ForwardEgressZone::Preserve,
        "reverse hit: the resolved LAN zone is the forward INGRESS leg and \
         must not be written as the forward egress (WAN->LAN flip, #14941)"
    );
    assert_eq!(
        forward_egress_zone_for_hit(true, None, wan),
        ForwardEgressZone::Preserve
    );
    assert_eq!(ForwardEgressZone::Zone(wan).as_option(), Some(wan));
    assert_eq!(ForwardEgressZone::Preserve.as_option(), None);
}

/// #14941: a stale REVERSE hit revalidated at the descriptor level must
/// leave the pair's zones untouched (forward egress WAN, reverse
/// ingress WAN), and the packet stays an Owner so its deferred refresh
/// (`apply_deferred_owner_hit`) still runs. Pre-fix, the reverse
/// re-resolve wrote the LAN reply-egress into `reverse.ingress_zone`;
/// the next ACK arrived from WAN, classified Foreign, skipped refresh,
/// and the session idled out at ~28s (#14300).
#[test]
fn reverse_hit_revalidation_preserves_pair_zones_14941() {
    let forwarding = reverse_revalidation_forwarding_14941();
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    let (forward, reverse, ..) = pair_14941(&mut sessions);
    sessions.set_forwarding_revalidation_gen(2, 2);

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    let peer_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> =
        Vec::new();
    let flow = SessionFlow {
        src_ip: reverse.src_ip,
        dst_ip: reverse.dst_ip,
        forward_key: reverse.clone(),
    };
    let resolved = crate::afxdp::session_glue::resolve_flow_session_decision(
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat,
            forward_wire_sessions: &shared_wire,
            owner_rg_indexes: &owner_indexes,
            peer_worker_commands: &peer_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_ns(2_000_000_000),
        },
        &forwarding,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        &flow,
        6,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("stale reverse hit resolves");
    assert!(resolved.metadata.is_reverse);

    let (_, stored_rev, _) = sessions
        .entry_with_origin(&reverse)
        .expect("reverse entry present");
    assert_eq!(
        stored_rev.ingress_zone,
        crate::test_zone_ids::TEST_WAN_ZONE_ID,
        "reverse ingress stays the forward egress zone (WAN); the reverse \
         re-resolve's LAN egress must not flip it (#14941)"
    );
    assert_eq!(
        stored_rev.egress_zone,
        crate::test_zone_ids::TEST_LAN_ZONE_ID,
        "reverse egress (forward ingress) is untouched by the forward-egress persist"
    );
    let (_, stored_fwd, _) = sessions
        .entry_with_origin(&forward)
        .expect("forward entry present");
    assert_eq!(
        stored_fwd.egress_zone,
        crate::test_zone_ids::TEST_WAN_ZONE_ID
    );
    assert_eq!(
        stored_fwd.ingress_zone,
        crate::test_zone_ids::TEST_LAN_ZONE_ID
    );

    // The ACK-refresh consequence: the same WAN arrival is still an
    // Owner (not Foreign), so the poll path replays the deferred hit
    // refresh. Assert both the authority verdict on the STORED zones
    // and that the deferred refresh machinery accepts the pair.
    let meta = crate::afxdp::tests_support::txn_meta_v4(12, 0x10, 54);
    assert_eq!(
        session_hit_authority(
            &forwarding,
            &stored_rev,
            SessionOrigin::ReverseFlow,
            meta,
            false,
            None,
        ),
        HitAuthority::Owner,
        "ACK arriving from WAN after reverse revalidation is Owner, not Foreign"
    );
    // Deferred refresh is the poll path's Owner-only replay; it must
    // still find the pair (a Foreign verdict would skip it entirely).
    sessions.apply_deferred_owner_hit(&reverse, 3_000_000_000, 0x10);
    assert!(
        sessions.entry_with_origin(&reverse).is_some(),
        "deferred owner refresh keeps the reverse entry live"
    );
}

/// #14941 control: a stale FORWARD hit revalidated to a NEW egress zone
/// still rebinds the pair (forward egress and reverse ingress move
/// together) — the #14318 reroute behaviour is not regressed by the
/// direction-relative mapping.
#[test]
fn forward_hit_revalidation_still_rebinds_pair_14941() {
    let mut forwarding = reverse_revalidation_forwarding_14941();
    // Move 8.8.8.8 onto the dmz egress (ifindex 26): the forward
    // re-resolve now names dmz as the new forward egress zone.
    forwarding.routes_v4.insert(
        "inet.0".to_string(),
        vec![crate::afxdp::RouteEntryV4 {
            prefix: crate::afxdp::PrefixV4::from_net(
                ipnet::Ipv4Net::new(Ipv4Addr::new(8, 8, 8, 0), 24).expect("server prefix"),
            ),
            next_hops: vec![crate::afxdp::RouteNextHopV4 {
                next_hop: Some(Ipv4Addr::new(10, 0, 0, 254)),
                ifindex: 26,
                logical_interface_id: 0,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 0,
            mtu: 1500,
            rule_priority: 0,
        }],
    );
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    let (forward, reverse, ..) = pair_14941(&mut sessions);
    sessions.set_forwarding_revalidation_gen(2, 2);

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    let peer_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> =
        Vec::new();
    let flow = SessionFlow {
        src_ip: forward.src_ip,
        dst_ip: forward.dst_ip,
        forward_key: forward.clone(),
    };
    let _resolved = crate::afxdp::session_glue::resolve_flow_session_decision(
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat,
            forward_wire_sessions: &shared_wire,
            owner_rg_indexes: &owner_indexes,
            peer_worker_commands: &peer_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_ns(2_000_000_000),
        },
        &forwarding,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        &flow,
        6,
        0x10,
        24,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("stale forward hit resolves");
    let (_, stored_fwd, _) = sessions
        .entry_with_origin(&forward)
        .expect("forward entry present");
    assert_eq!(
        stored_fwd.egress_zone,
        crate::test_zone_ids::TEST_DMZ_ZONE_ID,
        "forward reroute to dmz rebinds the forward egress zone (#14318)"
    );
    let (_, stored_rev, _) = sessions
        .entry_with_origin(&reverse)
        .expect("reverse entry present");
    assert_eq!(
        stored_rev.ingress_zone,
        crate::test_zone_ids::TEST_DMZ_ZONE_ID,
        "reverse ingress follows the forward egress on a forward reroute"
    );
}

// ---------------------------------------------------------------------------
// #15176: session-hit NAT revalidation must rebuild the SAME ingress
// interface/RI scope admission used. A fabric-ingress (or identity-less
// imported) forward row records (0,0) ingress identity; evaluating the
// scoped rule against that empty scope revoked every interface/RI-scoped
// SNAT/DNAT/static session at the first generation change. The fix records
// the validated NAT-scope ifindex at admission and, when none is recorded,
// declines to revoke on scope grounds.
// ---------------------------------------------------------------------------

/// #15176 fixture: LAN unit 21 named `ge-0/0/0.0` in RI `cust-a`; WAN 12.
/// The pool SNAT rule is scoped `from interface ge-0/0/0.0` AND
/// `from routing-instance cust-a`, so it matches ONLY under the recorded
/// scope (21) — never under the empty scope a (0,0) row rebuilds.
fn scoped_snat_forwarding_15176() -> ForwardingState {
    let mut forwarding = imported_snat_forwarding(false);
    forwarding
        .ifindex_to_config_name
        .insert(21, "ge-0/0/0.0".to_string());
    forwarding
        .ifindex_to_routing_instance
        .insert(21, "cust-a".to_string());
    forwarding.ifindex_to_zone_id.insert(21, 1);
    forwarding
        .ifindex_to_config_name
        .insert(12, "ge-0/0/1.0".to_string());
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "scoped-pool".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            from_interface: "ge-0/0/0.0".to_string(),
            from_routing_instance: "cust-a".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        }]);
    forwarding
}

fn scoped_snat_case_15176(
    fabric_ingress: bool,
    nat_scope_ifindex: Option<i32>,
) -> (SessionDecision, SessionMetadata, SessionKey) {
    let (forwarding, decision, mut metadata, key) =
        snat_vlan_trunk_case_12861(scoped_snat_forwarding_15176(), 0, 0, fabric_ingress);
    let _ = forwarding;
    metadata.nat_scope_ifindex = nat_scope_ifindex;
    (decision, metadata, key)
}

fn scoped_snat_hit_15176(
    forwarding: &ForwardingState,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    key: &SessionKey,
) -> Option<PolicyRevocation> {
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        metadata.clone(),
        SessionOrigin::SyncImport,
        1_000_000,
        key.protocol,
        0x02,
    ));
    sessions.set_source_nat_static(key, Some(false));
    sessions.set_forwarding_revalidation_gen(2, 2);
    source_nat_revocation_on_session_hit(
        forwarding,
        &mut sessions,
        key,
        metadata,
        decision,
        &flow,
        SessionOrigin::SyncImport,
        Some(false),
        None,
        1_000_000_000,
        None,
    )
}

/// #15176 RED (fabric): a fabric-ingress SNAT session whose recorded scope
/// is the peer's LAN unit survives an unchanged scoped rule. Pre-fix the
/// (0,0) identity rebuilt an empty scope and the session was revoked.
#[test]
fn fabric_scoped_snat_survives_with_recorded_scope_15176() {
    let (decision, metadata, key) = scoped_snat_case_15176(true, Some(21));
    assert!(
        scoped_snat_hit_15176(&scoped_snat_forwarding_15176(), decision, &metadata, &key).is_none(),
        "fabric SNAT with recorded scope must survive the unchanged scoped rule"
    );
}

/// #15176 RED (imported): an identity-less imported SNAT session (no scope
/// recorded) is kept, not revoked against an empty scope.
#[test]
fn imported_scopeless_snat_kept_without_recorded_scope_15176() {
    let (decision, metadata, key) = scoped_snat_case_15176(false, None);
    assert!(
        scoped_snat_hit_15176(&scoped_snat_forwarding_15176(), decision, &metadata, &key).is_none(),
        "identity-less imported SNAT must be kept when no scope is recorded"
    );
}

/// #15176 anti-mutant: with a scope recorded, withdrawing the scoped rule
/// still revokes — the keep is scoped to the no-scope case only.
#[test]
fn recorded_scope_snat_revoked_when_rule_withdrawn_15176() {
    let (decision, metadata, key) = scoped_snat_case_15176(true, Some(21));
    let mut no_rules = scoped_snat_forwarding_15176();
    no_rules.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    let revocation = scoped_snat_hit_15176(&no_rules, decision, &metadata, &key)
        .expect("recorded-scope SNAT must revoke when its rule is withdrawn");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #15176 anti-mutant: a recorded scope that no longer matches the rule's
/// interface (rescoped to another unit) still revokes.
#[test]
fn recorded_scope_snat_revoked_when_rescoped_15176() {
    let (decision, metadata, key) = scoped_snat_case_15176(true, Some(22));
    let revocation =
        scoped_snat_hit_15176(&scoped_snat_forwarding_15176(), decision, &metadata, &key)
            .expect("SNAT recorded under a different scope must revoke when rescoped");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #15176 control: a local (non-fabric, non-imported) scoped SNAT session
/// with its scope recorded is unchanged — survives when the rule stands.
#[test]
fn local_scoped_snat_survives_unchanged_15176() {
    let (decision, metadata, key) = scoped_snat_case_15176(false, Some(21));
    assert!(
        scoped_snat_hit_15176(&scoped_snat_forwarding_15176(), decision, &metadata, &key).is_none(),
        "local scoped SNAT must survive the unchanged rule"
    );
}
// ---------------------------------------------------------------------------
// #18927 child 2: an identity-less scope-less dynamic SNAT row whose live
// dynamic source-NAT rule list is EMPTY cannot be authorized by any scope:
// zero live dynamic rules match no ingress/RI/logical-unit reading. The
// row must continue through owner/FIB/zone/static/destination judgment and
// revoke StaleSourceNat instead of taking the unconditional #15176 decline.
// ---------------------------------------------------------------------------

/// #18927 RED-first mandate cell: identity-less scope-less imported SNAT
/// with explicit dynamic provenance and an EMPTY live dynamic rule list,
/// judged by a nonterminal owner resolution, must revoke.
#[test]
fn identityless_scopeless_snat_empty_live_rules_revokes_18927() {
    let (decision, metadata, key) = scoped_snat_case_15176(false, None);
    let mut no_rules = scoped_snat_forwarding_15176();
    no_rules.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    let revocation = scoped_snat_hit_15176(&no_rules, decision, &metadata, &key)
        .expect("empty dynamic rule list must revoke the identity-less scope-less SNAT row");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

fn no_live_dynamic_snat_18927() -> ForwardingState {
    let mut forwarding = scoped_snat_forwarding_15176();
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    forwarding
}

fn install_unjudged_reverse_pair_18927(
    case: &(
        SessionKey,
        SessionKey,
        SessionDecision,
        SessionMetadata,
        SessionDecision,
        SessionMetadata,
        SessionOrigin,
        Option<bool>,
    ),
) -> SessionTable {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let mut synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    synced.decision = case.2;
    synced.metadata = case.3.clone();
    synced.source_nat_static = case.7;

    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(synced.into_session_install(1), false));
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    sessions.set_source_nat_static(&case.0, case.7);
    sessions.set_source_nat_static(&case.1, case.7);
    sessions.account_packet(&case.0, 100, 0x10, 0);
    sessions.account_packet(&case.1, 100, 0x10, 0);
    sessions.set_forwarding_revalidation_gen(2, 2);
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&case.0),
        None,
        "peer-imported forward row must remain unjudged"
    );
    sessions
}

/// The reverse hit reaches the same forward-row validator as the forward
/// twin, and the exact empty-live-rules reason overrides only the unjudged
/// epoch keep for an established imported pair.
#[test]
fn identityless_scopeless_snat_empty_live_rules_reverse_revokes_18927() {
    let mut case = reverse_snat_case_13652();
    case.3.nat_scope_ifindex = None;
    case.5.nat_scope_ifindex = None;
    let no_rules = no_live_dynamic_snat_18927();
    let mut sessions = install_unjudged_reverse_pair_18927(&case);

    let revocation = reverse_snat_hit_13652(&no_rules, &mut sessions, &case)
        .expect("empty live dynamic rules must revoke the established reverse-hit pair");
    assert_eq!(revocation.canonical_key.as_ref(), Some(&case.0));
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// A tagged ingress with no current logical-unit mapping has no truthful
/// scope. Empty rules still revoke through the invariant candidate, but a live
/// list is never judged against the raw parent as a fallback.
#[test]
fn positive_tagged_ingress_missing_logical_map_empty_rules_revokes_18927() {
    let (decision, mut metadata, key) = scoped_snat_case_15176(false, None);
    metadata.ingress_ifindex = 11;
    metadata.ingress_vlan_id = 50;
    metadata.fabric_ingress = false;
    let mut forwarding = no_live_dynamic_snat_18927();
    // The parent has a usable zone, but deliberately no (11, 50) logical unit.
    forwarding.ifindex_to_zone_id.insert(11, 1);
    forwarding.ifindex_unambiguous_zone_id.insert(12, 2);
    let revocation = scoped_snat_hit_15176(&forwarding, decision, &metadata, &key)
        .expect("empty rules must revoke despite the unmapped tagged ingress identity");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));

    // Reverse twin: the forward companion has the same unmapped tagged
    // identity, and the reverse import has no judged epoch or forward VLAN.
    let mut case = reverse_snat_case_13652();
    case.3.nat_scope_ifindex = None;
    case.3.ingress_ifindex = 11;
    case.3.ingress_vlan_id = 50;
    case.3.fabric_ingress = false;
    case.5.nat_scope_ifindex = None;
    let mut sessions = install_unjudged_reverse_pair_18927(&case);
    let revocation = reverse_snat_hit_13652(&forwarding, &mut sessions, &case)
        .expect("empty rules must revoke the reverse hit for an unmapped tagged ingress");
    assert_eq!(revocation.canonical_key.as_ref(), Some(&case.0));
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

#[test]
fn positive_tagged_ingress_missing_logical_map_nonempty_rules_kept_18927() {
    let (decision, mut metadata, key) = scoped_snat_case_15176(false, None);
    metadata.ingress_ifindex = 11;
    metadata.ingress_vlan_id = 50;
    metadata.fabric_ingress = false;
    let mut forwarding = scoped_snat_forwarding_15176();
    // If the old raw-parent fallback were judged, this would resolve to lan
    // and invalidate the interface/RI-scoped rule. The unmapped tag instead
    // remains an ambiguous scope and is kept.
    forwarding.ifindex_to_zone_id.insert(11, 1);
    assert!(
        scoped_snat_hit_15176(&forwarding, decision, &metadata, &key).is_none(),
        "an unmapped tagged ingress must not be judged against its raw parent"
    );

    let mut case = reverse_snat_case_13652();
    case.3.nat_scope_ifindex = None;
    case.3.ingress_ifindex = 11;
    case.3.ingress_vlan_id = 50;
    case.3.fabric_ingress = false;
    case.5.nat_scope_ifindex = None;
    let mut sessions = install_unjudged_reverse_pair_18927(&case);
    assert!(
        reverse_snat_hit_13652(&forwarding, &mut sessions, &case).is_none(),
        "a non-empty rule set must keep the reverse hit with unmapped tagged ingress"
    );
}

#[test]
fn composed_dnat_dynamic_snat_empty_rules_revokes_18927() {
    let (mut decision, metadata, key) = scoped_snat_case_15176(false, None);
    decision.nat.rewrite_dst = Some("10.0.0.10".parse().expect("DNAT destination"));
    decision.nat.rewrite_dst_port = Some(8443);
    let mut forwarding = no_live_dynamic_snat_18927();
    let dnat = crate::protocol::DestinationNATRuleSnapshot {
        name: "web-forward-18927".to_string(),
        destination_address: "198.51.100.1".to_string(),
        destination_port: 443,
        protocol: "tcp".to_string(),
        pool_address: "10.0.0.10".to_string(),
        pool_port: 8443,
        ..Default::default()
    };
    forwarding.dnat_table = crate::nat::DnatTable::from_snapshots(
        &[dnat],
        &crate::nat::NatCounterStore::default(),
    );
    let (valid, static_nat, invalid_reason) = source_nat_translation_still_valid(
        &forwarding,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(!valid, "empty dynamic rules invalidate the source translation");
    assert_eq!(static_nat, None);
    assert_eq!(
        invalid_reason,
        Some(SourceNatInvalidReason::InvalidNoLiveDynamicRules),
        "valid composed DNAT must retain the special empty-rule reason"
    );
    let revocation = scoped_snat_hit_15176(&forwarding, decision, &metadata, &key)
        .expect("valid composed DNAT+SNAT with empty dynamic rules must revoke");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

#[test]
fn composed_dnat_dynamic_snat_empty_rules_reverse_revokes_18927() {
    let mut case = reverse_snat_case_13652();
    case.3.nat_scope_ifindex = None;
    case.5.nat_scope_ifindex = None;
    case.2.nat.rewrite_dst = Some("10.0.0.10".parse().expect("DNAT destination"));
    case.2.nat.rewrite_dst_port = Some(8443);
    case.1 = crate::session::reverse_session_key(&case.0, case.2.nat);
    case.4 = SessionDecision {
        nat: case.2.nat.reverse(
            case.0.src_ip,
            case.0.dst_ip,
            case.0.src_port,
            case.0.dst_port,
        ),
        ..case.2
    };
    let mut forwarding = no_live_dynamic_snat_18927();
    forwarding.dnat_table = crate::nat::DnatTable::from_snapshots(
        &[crate::protocol::DestinationNATRuleSnapshot {
            name: "web-forward-18927".to_string(),
            destination_address: "198.51.100.1".to_string(),
            destination_port: 443,
            protocol: "tcp".to_string(),
            pool_address: "10.0.0.10".to_string(),
            pool_port: 8443,
            ..Default::default()
        }],
        &crate::nat::NatCounterStore::default(),
    );
    let mut sessions = install_unjudged_reverse_pair_18927(&case);
    assert!(sessions.forward_established_with_traffic(&case.0));
    let revocation = reverse_snat_hit_13652(&forwarding, &mut sessions, &case)
        .expect("valid composed DNAT+SNAT must revoke the established reverse hit");
    assert_eq!(revocation.canonical_key.as_ref(), Some(&case.0));
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&case.0),
        None,
        "revocation must not stamp the unjudged forward row"
    );
}

#[test]
fn composed_dnat_invalid_destination_is_ordinary_empty_snat_invalidity_18927() {
    let (mut decision, metadata, key) = scoped_snat_case_15176(false, None);
    decision.nat.rewrite_dst = Some("10.0.0.10".parse().expect("DNAT destination"));
    decision.nat.rewrite_dst_port = Some(8443);
    let forwarding = no_live_dynamic_snat_18927();
    let (valid, static_nat, reason) = source_nat_translation_still_valid(
        &forwarding,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(!valid, "the withdrawn destination rule must invalidate the row");
    assert_eq!(static_nat, None);
    assert_eq!(
        reason, None,
        "invalid destination is ordinary invalidity, not empty-live-rules evidence"
    );

    // Reverse imported companion: invalid destination stays on the ordinary
    // path, so the unjudged-epoch keep still applies instead of being bypassed.
    let mut case = reverse_snat_case_13652();
    case.3.nat_scope_ifindex = None;
    case.5.nat_scope_ifindex = None;
    case.2.nat.rewrite_dst = decision.nat.rewrite_dst;
    case.2.nat.rewrite_dst_port = decision.nat.rewrite_dst_port;
    case.4 = SessionDecision {
        nat: case.2.nat.reverse(
            case.0.src_ip,
            case.0.dst_ip,
            case.0.src_port,
            case.0.dst_port,
        ),
        ..case.2
    };
    let mut sessions = install_unjudged_reverse_pair_18927(&case);
    assert!(
        reverse_snat_hit_13652(&forwarding, &mut sessions, &case).is_none(),
        "invalid destination must not bypass the unjudged reverse epoch keep"
    );
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&case.0),
        None
    );
}

/// Terminal and non-owner forwarding dispositions remain ahead of the
/// no-live-dynamic-rules reason; they do not authorize a local revoke.
#[test]
fn empty_dynamic_rules_keep_terminal_fabric_and_hainactive_declines_18927() {
    let forwarding = no_live_dynamic_snat_18927();
    for (name, disposition, egress_ifindex) in [
        ("stored terminal", ForwardingDisposition::DiscardRoute, 0),
        ("FabricRedirect", ForwardingDisposition::FabricRedirect, 4),
        ("HAInactive", ForwardingDisposition::HAInactive, 12),
    ] {
        let (mut decision, metadata, key) = scoped_snat_case_15176(false, None);
        decision.resolution.disposition = disposition;
        decision.resolution.egress_ifindex = egress_ifindex;
        assert!(
            scoped_snat_hit_15176(&forwarding, decision, &metadata, &key).is_none(),
            "{name} decline must remain ahead of empty-rule revocation"
        );
    }
}

#[test]
fn empty_dynamic_rules_keep_non_owner_gateway_fallback_18927() {
    use crate::afxdp::tests_split_rg_failback_18531::{
        exported_forward, rg_taking_node_forwarding, split_ha, Family,
    };

    const WAN_GATEWAY_UNIT_IFINDEX: i32 = 13;
    let now_ns = crate::afxdp::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha_state = split_ha(now_secs);
    let mut forwarding = rg_taking_node_forwarding();
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    let mut imported = exported_forward(&forwarding, Family::V4);
    imported.metadata.nat_scope_ifindex = None;
    imported.decision.resolution.egress_ifindex = WAN_GATEWAY_UNIT_IFINDEX;
    let key = imported.key.clone();
    let decision = imported.decision;
    let metadata = imported.metadata.clone();
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        metadata.clone(),
        SessionOrigin::SyncImport,
        1_000_000,
        key.protocol,
        0x10,
    ));
    sessions.set_source_nat_static(&key, Some(false));
    sessions.set_forwarding_revalidation_gen(2, 2);
    assert!(
        source_nat_revocation_on_session_hit_with_ingress(
            &forwarding,
            &mut sessions,
            &key,
            &metadata,
            metadata.ingress_ifindex,
            metadata.ingress_vlan_id,
            decision,
            &flow,
            SessionOrigin::SyncImport,
            Some(false),
            None,
            now_ns,
            None,
            false,
            Some((&ha_state, now_secs)),
            None,
        )
        .is_none(),
        "a non-owner split-FIB fallback must decline before no-live-rule revocation"
    );
    assert!(sessions.entry_with_origin(&key).is_some());
}

/// The special discriminant is emitted only after the normal owner/FIB/zone,
/// provenance, static-precedence and destination checks. Every other invalid
/// shape remains ordinary invalidity.
#[test]
fn empty_dynamic_rule_reason_requires_all_normal_checks_18927() {
    let (decision, metadata, key) = scoped_snat_case_15176(false, None);
    let no_rules = no_live_dynamic_snat_18927();
    let (valid, _, reason) = source_nat_translation_still_valid(
        &no_rules,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(!valid);
    assert_eq!(
        reason,
        Some(SourceNatInvalidReason::InvalidNoLiveDynamicRules)
    );

    let mut missing_egress = decision;
    missing_egress.resolution.egress_ifindex = 999;
    let (valid, _, reason) = source_nat_translation_still_valid(
        &no_rules,
        &missing_egress,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(!valid);
    assert_eq!(reason, None, "FIB egress miss is ordinary invalidity");

    let mut missing_zone = no_live_dynamic_snat_18927();
    missing_zone.zone_id_to_name.remove(&1);
    let (valid, _, reason) = source_nat_translation_still_valid(
        &missing_zone,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(!valid);
    assert_eq!(reason, None, "missing zone evidence is ordinary invalidity");

    let (valid, _, reason) = source_nat_translation_still_valid(
        &no_rules,
        &decision,
        &metadata,
        &key,
        None,
        1_000_000_000,
        None,
        false,
    );
    assert!(!valid);
    assert_eq!(reason, None, "unknown provenance is not proof of dynamic SNAT");

    let mut static_conflict = no_live_dynamic_snat_18927();
    static_conflict.static_nat = imported_snat_forwarding(true).static_nat;
    let (valid, _, reason) = source_nat_translation_still_valid(
        &static_conflict,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(!valid);
    assert_eq!(reason, None, "static SNAT precedence conflict is ordinary invalidity");

    let nonempty_mismatch = scoped_snat_forwarding_15176();
    let (valid, _, reason) = source_nat_translation_still_valid(
        &nonempty_mismatch,
        &decision,
        &metadata,
        &key,
        Some(false),
        1_000_000_000,
        None,
        false,
    );
    assert!(!valid);
    assert_eq!(reason, None, "nonempty source-rule mismatch is ordinary invalidity");
}

#[test]
fn rebound_dynamic_translation_reason_requires_recorded_scope_and_tcp_udp_18927() {
    let (decision, metadata, key) = scoped_snat_case_15176(true, Some(21));
    let mut rebound = scoped_snat_forwarding_15176();
    rebound.source_nat_rules = crate::nat::parse_source_nat_rules(&[
        crate::protocol::SourceNATRuleSnapshot {
            name: "disjoint-rebound-pool-18927".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            from_interface: "ge-0/0/0.0".to_string(),
            from_routing_instance: "cust-a".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.99/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        },
    ]);
    let check = |forwarding: &ForwardingState,
                 decision: &SessionDecision,
                 metadata: &SessionMetadata,
                 key: &SessionKey,
                 stored_static| {
        source_nat_translation_still_valid(
            forwarding,
            decision,
            metadata,
            key,
            stored_static,
            1_000_000_000,
            None,
            false,
        )
    };

    let (valid, static_nat, reason) = check(&rebound, &decision, &metadata, &key, Some(false));
    assert!(!valid, "the old pool address is outside the rebound pool");
    assert_eq!(static_nat, None);
    assert_eq!(
        reason,
        Some(SourceNatInvalidReason::InvalidDynamicTranslationRebound),
        "only a recorded-scope TCP mismatch with live dynamic rules gets the rebound reason"
    );

    let unchanged = scoped_snat_forwarding_15176();
    let (valid, _, reason) = check(&unchanged, &decision, &metadata, &key, Some(false));
    assert!(valid, "the matching live pool remains a valid translation");
    assert_eq!(reason, None, "a valid-rule twin has no invalidity reason");

    let (scopeless_decision, scopeless_metadata, scopeless_key) =
        scoped_snat_case_15176(false, None);
    let (valid, _, reason) = check(
        &rebound,
        &scopeless_decision,
        &scopeless_metadata,
        &scopeless_key,
        Some(false),
    );
    assert!(!valid);
    assert_eq!(reason, None, "scope-less mismatch is not rebound proof");

    // Re-deriveable scope is still not admission provenance. The interface
    // mapping resolves to another interface/RI, so this is an invalid
    // non-empty mismatch but must remain ordinary invalidity.
    let mut derivable_case = reverse_snat_case_13652();
    derivable_case.3.nat_scope_ifindex = None;
    derivable_case.3.ingress_ifindex = 11;
    derivable_case.3.ingress_vlan_id = 50;
    derivable_case.3.fabric_ingress = false;
    let mut derivable_forwarding = rebound.clone();
    derivable_forwarding
        .ingress_logical_ifindex
        .insert((11, 50), 22);
    derivable_forwarding.ifindex_to_zone_id.insert(22, 1);
    derivable_forwarding.ifindex_unambiguous_zone_id.insert(12, 2);
    derivable_forwarding
        .ifindex_to_config_name
        .insert(22, "other.0".to_string());
    derivable_forwarding
        .ifindex_to_routing_instance
        .insert(22, "other".to_string());
    let (valid, _, reason) = check(
        &derivable_forwarding,
        &derivable_case.2,
        &derivable_case.3,
        &derivable_case.0,
        Some(false),
    );
    assert!(!valid);
    assert_eq!(reason, None, "derivable scope is not recorded provenance");

    let mut icmp_decision = decision;
    icmp_decision.nat.source_nat_icmp = None;
    let mut icmp_key = key.clone();
    icmp_key.protocol = libc::IPPROTO_ICMP as u8;
    let (valid, _, reason) = check(
        &rebound,
        &icmp_decision,
        &metadata,
        &icmp_key,
        Some(false),
    );
    assert!(!valid);
    assert_eq!(
        reason, None,
        "ICMP without a recorded type/code selector is outside the rebound reason"
    );

    let mut missing_egress = decision;
    missing_egress.resolution.egress_ifindex = 999;
    let (valid, _, reason) = check(
        &rebound,
        &missing_egress,
        &metadata,
        &key,
        Some(false),
    );
    assert!(!valid);
    assert_eq!(reason, None, "egress miss remains ordinary invalidity");

    let mut missing_zone = rebound.clone();
    missing_zone.zone_id_to_name.remove(&2);
    let (valid, _, reason) = check(&missing_zone, &decision, &metadata, &key, Some(false));
    assert!(!valid);
    assert_eq!(reason, None, "zone miss remains ordinary invalidity");

    let mut static_conflict = rebound.clone();
    static_conflict.static_nat = imported_snat_forwarding(true).static_nat;
    let (valid, _, reason) = check(
        &static_conflict,
        &decision,
        &metadata,
        &key,
        Some(false),
    );
    assert!(!valid);
    assert_eq!(reason, None, "static precedence remains ordinary invalidity");

    let mut invalid_destination = decision;
    invalid_destination.nat.rewrite_dst =
        Some("10.0.0.11".parse().expect("invalid DNAT destination"));
    invalid_destination.nat.rewrite_dst_port = Some(8443);
    let mut invalid_destination_forwarding = rebound.clone();
    invalid_destination_forwarding.dnat_table = crate::nat::DnatTable::from_snapshots(
        &[crate::protocol::DestinationNATRuleSnapshot {
            name: "destination-guard-18927".to_string(),
            destination_address: "198.51.100.1".to_string(),
            destination_port: 443,
            protocol: "tcp".to_string(),
            pool_address: "10.0.0.10".to_string(),
            pool_port: 8443,
            ..Default::default()
        }],
        &crate::nat::NatCounterStore::default(),
    );
    let (valid, _, reason) = check(
        &invalid_destination_forwarding,
        &invalid_destination,
        &metadata,
        &key,
        Some(false),
    );
    assert!(!valid);
    assert_eq!(reason, None, "invalid destination translation is not rebound proof");
}

#[test]
fn ordinary_invalid_reverse_hit_keeps_unjudged_epoch_with_scope_evidence_18927() {

    // A recorded NAT-scope stamp alone is not a reason to bypass the
    // unjudged-epoch keep: an egress miss remains ordinary invalidity.
    let mut recorded_scope_case = reverse_snat_case_13652();
    let mut missing_egress = recorded_scope_case.2;
    missing_egress.resolution.egress_ifindex = 999;
    recorded_scope_case.2 = missing_egress;
    let mut sessions = install_unjudged_reverse_pair_18927(&recorded_scope_case);
    assert!(
        reverse_snat_hit_13652(
            &no_live_dynamic_snat_18927(),
            &mut sessions,
            &recorded_scope_case
        )
        .is_none(),
        "recorded scope must not bypass the reverse unjudged-epoch keep"
    );
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&recorded_scope_case.0),
        None,
        "ordinary invalidity must not stamp an epoch"
    );

    // A currently derivable logical ingress mapping is also only scope
    // evidence. A non-empty mismatch remains ordinary invalidity and obeys
    // the same reverse epoch keep.
    let mut mapped_case = reverse_snat_case_13652();
    mapped_case.3.nat_scope_ifindex = None;
    mapped_case.3.ingress_ifindex = 11;
    mapped_case.3.ingress_vlan_id = 50;
    mapped_case.3.fabric_ingress = false;
    mapped_case.5.nat_scope_ifindex = None;
    mapped_case.5.fabric_ingress = false;
    let mut mapped_forwarding = scoped_snat_forwarding_15176();
    mapped_forwarding.ingress_logical_ifindex.insert((11, 50), 22);
    mapped_forwarding.ifindex_to_zone_id.insert(22, 1);
    mapped_forwarding
        .ifindex_unambiguous_zone_id
        .insert(12, 2);
    mapped_forwarding
        .ifindex_to_config_name
        .insert(22, "other.0".to_string());
    mapped_forwarding
        .ifindex_to_routing_instance
        .insert(22, "other".to_string());
    let mut sessions = install_unjudged_reverse_pair_18927(&mapped_case);
    assert!(
        reverse_snat_hit_13652(&mapped_forwarding, &mut sessions, &mapped_case).is_none(),
        "derivable logical scope must not bypass the reverse unjudged-epoch keep"
    );
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&mapped_case.0),
        None,
        "ordinary nonempty mismatch must not stamp an epoch"
    );
}


const SESSION_SYNC_SCOPE_COHORT_18927: &str =
    include_str!("../../../../pkg/dataplane/userspace/testdata/session_sync_scope_cohort_18927.jsonl");

fn session_sync_scope_forwarding_18927(
    request: &crate::protocol::SessionSyncRequest,
    empty_dynamic_rules: bool,
) -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    forwarding.zone_id_to_name.insert(3, "dmz".to_string());
    forwarding.ifindex_to_zone_id.insert(20, 3);
    forwarding
        .ifindex_to_config_name
        .insert(20, "reth0".to_string());
    forwarding
        .ifindex_to_routing_instance
        .insert(20, "default".to_string());
    forwarding.ingress_logical_ifindex.insert((20, 80), 22);
    forwarding.ifindex_to_zone_id.insert(22, 1);
    forwarding
        .ifindex_to_config_name
        .insert(22, "reth0.80".to_string());
    forwarding
        .ifindex_to_routing_instance
        .insert(22, "cust-a".to_string());
    assert!(request.egress_ifindex > 0, "cohort row must name a real egress");
    forwarding
        .ifindex_unambiguous_zone_id
        .insert(request.egress_ifindex, 2);
    forwarding.egress.insert(
        request.egress_ifindex,
        EgressInterface {
            bind_ifindex: request.egress_ifindex,
            vlan_id: request.tx_vlan_id,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some("203.0.113.254".parse().expect("egress IPv4")),
            primary_v6: None,
        },
    );
    if !empty_dynamic_rules {
        forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[
            crate::protocol::SourceNATRuleSnapshot {
                name: "session-sync-scope-cohort-18927".to_string(),
                from_zone: "lan".to_string(),
                to_zone: "wan".to_string(),
                from_interface: "reth0.80".to_string(),
                from_routing_instance: "cust-a".to_string(),
                source_addresses: vec![format!("{}/32", request.src_ip)],
                pool_addresses: vec![format!("{}/32", request.nat_src_ip)],
                port_low: request.nat_src_port,
                port_high: request.nat_src_port,
                ..Default::default()
            },
        ]);
    }
    forwarding
}

/// Each imported JSONL request is the exact Go-produced request record. The
/// matrix varies only live dynamic-rule presence and hit direction; all
/// metadata comes from `build_synced_session_entry`, never Rust literals.
#[test]
fn session_sync_scope_cohort_owner_hit_matrix_18927() {
    let zones = rustc_hash::FxHashMap::from_iter([
        ("lan".to_string(), 1),
        ("wan".to_string(), 2),
    ]);
    let rows: Vec<_> = SESSION_SYNC_SCOPE_COHORT_18927
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(rows.len(), 9, "the retained Go cohort must have nine rows");

    let mut scope_less_identity_bearing_rows = 0;
    let mut scope_less_identityless_rows = 0;
    let mut scope_present_rows = 0;
    let mut scope_less_identity_bearing_cases = 0;
    let mut identityless_matching_keeps = 0;
    let mut identityless_empty_revokes = 0;
    let mut scope_present_cases = 0;
    let mut matching_rule_stamps = 0;
    let mut empty_list_revokes = 0;
    let mut total_cases = 0;
    let mut scope_less_identity_bearing_total = 0;
    let mut scope_less_identity_bearing_empty_revokes = 0;
    let mut scope_present_total = 0;
    let mut scope_present_empty_revokes = 0;

    for (row_index, line) in rows.iter().enumerate() {
        let request: crate::protocol::SessionSyncRequest =
            serde_json::from_str(line).expect("Go cohort row must be a SessionSyncRequest");
        assert_eq!(
            request.source_nat_provenance, 1,
            "row {} must carry explicit dynamic-SNAT provenance",
            row_index + 1
        );
        let identity_bearing = request.ingress_ifindex > 0;
        let scope_present = request.nat_scope_ifindex > 0;
        match (identity_bearing, scope_present) {
            (true, false) => {
                scope_less_identity_bearing_rows += 1;
                assert_eq!(
                    (request.ingress_ifindex, request.ingress_vlan_id),
                    (20, 80),
                    "identity-bearing cohort rows must exercise the controlled RETH unit"
                );
            }
            (false, false) => scope_less_identityless_rows += 1,
            (_, true) => scope_present_rows += 1,
        }

        for empty_dynamic_rules in [false, true] {
            for reverse_hit in [false, true] {
                total_cases += 1;
                if identity_bearing && !scope_present {
                    scope_less_identity_bearing_total += 1;
                }
                if scope_present {
                    scope_present_total += 1;
                }
                let synced = crate::server::helpers::build_synced_session_entry(
                    &request,
                    &zones,
                    0,
                )
                .expect("retained cohort request must import through the production builder");
                assert_eq!(synced.source_nat_static, Some(false));
                let forwarding =
                    session_sync_scope_forwarding_18927(&request, empty_dynamic_rules);
                let forward_key = synced.key.clone();
                let forward_decision = synced.decision;
                let forward_metadata = synced.metadata.clone();
                let forward_origin = synced.origin;
                let source_nat_static = synced.source_nat_static;
                let reverse_key =
                    crate::session::reverse_session_key(&forward_key, forward_decision.nat);
                let reverse_decision = SessionDecision {
                    nat: forward_decision.nat.reverse(
                        forward_key.src_ip,
                        forward_key.dst_ip,
                        forward_key.src_port,
                        forward_key.dst_port,
                    ),
                    ..forward_decision
                };
                let mut reverse_metadata = forward_metadata.clone();
                reverse_metadata.is_reverse = true;
                reverse_metadata.ingress_zone = forward_metadata.egress_zone;
                reverse_metadata.egress_zone = forward_metadata.ingress_zone;
                let mut sessions = SessionTable::new();
                sessions.set_forwarding_revalidation_gen(1, 1);
                assert!(
                    sessions.upsert_synced_with_origin(synced.into_session_install(1), false),
                    "row {} forward entry installs",
                    row_index + 1
                );
                assert!(sessions.install_with_protocol_with_origin(
                    reverse_key.clone(),
                    reverse_decision,
                    reverse_metadata.clone(),
                    SessionOrigin::ReverseFlow,
                    1_000_000,
                    reverse_key.protocol,
                    0x10,
                ));
                sessions.set_source_nat_static(&reverse_key, source_nat_static);
                sessions.account_packet(&forward_key, 100, 0x10, 0);
                sessions.account_packet(&reverse_key, 100, 0x10, 0);
                sessions.set_forwarding_revalidation_gen(2, 2);

                let hit_key = if reverse_hit {
                    &reverse_key
                } else {
                    &forward_key
                };
                let hit_metadata = if reverse_hit {
                    &reverse_metadata
                } else {
                    &forward_metadata
                };
                let hit_decision = if reverse_hit {
                    reverse_decision
                } else {
                    forward_decision
                };
                let hit_origin = if reverse_hit {
                    SessionOrigin::ReverseFlow
                } else {
                    forward_origin
                };
                let flow = if reverse_hit {
                    SessionFlow {
                        src_ip: reverse_key.src_ip,
                        dst_ip: reverse_key.dst_ip,
                        forward_key: reverse_key.clone(),
                    }
                } else {
                    SessionFlow {
                        src_ip: forward_key.src_ip,
                        dst_ip: forward_key.dst_ip,
                        forward_key: forward_key.clone(),
                    }
                };
                let revocation = source_nat_revocation_on_session_hit_with_ingress(
                    &forwarding,
                    &mut sessions,
                    hit_key,
                    hit_metadata,
                    if reverse_hit {
                        12
                    } else {
                        hit_metadata.ingress_ifindex
                    },
                    if reverse_hit {
                        200
                    } else {
                        hit_metadata.ingress_vlan_id
                    },
                    hit_decision,
                    &flow,
                    hit_origin,
                    source_nat_static,
                    None,
                    1_000_000_000,
                    None,
                    false,
                    None,
                    None,
                );
                let judged_epoch =
                    sessions.source_nat_revalidated_config_generation(&forward_key);
                if empty_dynamic_rules {
                    if identity_bearing && !scope_present {
                        scope_less_identity_bearing_empty_revokes += 1;
                    }
                    if scope_present {
                        scope_present_empty_revokes += 1;
                    }
                    empty_list_revokes += 1;
                    if !identity_bearing && !scope_present {
                        identityless_empty_revokes += 1;
                    }
                    assert!(
                        matches!(
                            revocation.as_ref().map(|result| result.reason),
                            Some(PolicyRevocationReason::StaleSourceNat)
                        ),
                        "row {} {} hit must revoke for the empty-list invariant",
                        row_index + 1,
                        if reverse_hit { "reverse" } else { "forward" }
                    );
                    assert_eq!(judged_epoch, None, "revocation must not stamp an epoch");
                } else if !identity_bearing && !scope_present {
                    identityless_matching_keeps += 1;
                    assert!(
                        revocation.is_none(),
                        "scope-less identity-less row {} {} hit must keep with live rules",
                        row_index + 1,
                        if reverse_hit { "reverse" } else { "forward" }
                    );
                    assert_eq!(
                        judged_epoch, None,
                        "ambiguous #15176 keep must not stamp an epoch"
                    );
                } else {
                    matching_rule_stamps += 1;
                    if identity_bearing && !scope_present {
                        scope_less_identity_bearing_cases += 1;
                    }
                    if scope_present {
                        scope_present_cases += 1;
                    }
                    assert!(
                        revocation.is_none(),
                        "row {} {} hit must survive the matching live rule",
                        row_index + 1,
                        if reverse_hit { "reverse" } else { "forward" }
                    );
                    assert_eq!(
                        judged_epoch,
                        Some(2),
                        "a valid owner judgment must stamp the current epoch"
                    );
                }
            }
        }
    }

    assert_eq!(scope_less_identity_bearing_rows, 3);
    assert_eq!(scope_less_identityless_rows, 3);
    assert_eq!(scope_present_rows, 3);
    assert_eq!(scope_less_identity_bearing_cases, 6);
    assert_eq!(identityless_matching_keeps, 6);
    assert_eq!(identityless_empty_revokes, 6);
    assert_eq!(scope_present_cases, 6);
    assert_eq!(matching_rule_stamps, 12);
    assert_eq!(empty_list_revokes, 18);
    assert_eq!(total_cases, 36);
    assert_eq!(scope_less_identity_bearing_total, 12);
    assert_eq!(scope_less_identity_bearing_empty_revokes, 6);
    assert_eq!(scope_present_total, 12);
    assert_eq!(scope_present_empty_revokes, 6);
}

// #15178: an established deterministic NAT64 session whose tuple is outside
// its subscriber's block under the LIVE geometry is revoked on its first
// stale hit; the same tuple under its minting geometry, and a round-robin
// NAT64 tuple, survive. Pre-fix the nat64 arm returned valid unconditionally.
#[test]
fn nat64_deterministic_stale_geometry_revokes_15178() {
    use std::net::Ipv6Addr;
    let mk_nat64 = |block_size: u16| {
        crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
            name: "napt64-15178".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_addresses: vec!["198.51.100.1".to_string()],
            deterministic_block_size: block_size,
            deterministic_blocks_per_ip: 2016,
            deterministic_host_prefix_len: 32,
            deterministic_host_base_v6: "2001:db8::".to_string(),
            ..Default::default()
        }])
    };
    // Mint under block 32: subscriber word 5 -> port in [1184,1215].
    let old_state = mk_nat64(32);
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let (pool_ip, old_port) = old_state
        .allocate_source(0, 6, sub, Ipv4Addr::new(8, 8, 8, 8), 40001, 443, 1_000_000_000)
        .expect("mint old tuple");
    assert!((1184..=1215).contains(&old_port));

    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6(sub),
        dst_ip: "64:ff9b::808:808".parse().expect("synthetic dst"),
        src_port: 40001,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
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
        nat: crate::nat::NatDecision {
            rewrite_src: Some(IpAddr::V4(pool_ip)),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            rewrite_src_port: Some(old_port),
            rewrite_dst_port: None,
            source_nat_icmp: None,
            nat64: true,
            nptv6: false,
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
    egress_zone: 2,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 24,
    ingress_vlan_id: 0,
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
    forward_ingress_vlan_id: None,
    nat_scope_ifindex: None, };
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: key.clone(),
    decision,
    metadata: metadata.clone(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: 6,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 15178,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, };
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let run = |nat64: crate::nat64::Nat64State| {
        let mut forwarding = ForwardingState::default();
        forwarding.nat64 = nat64;
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        assert!(sessions.upsert_synced_with_origin(entry.clone().into_session_install(1), false));
        source_nat_revocation_on_session_hit(
            &forwarding,
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            SessionOrigin::SyncImport,
            None,
            None,
            1_000_000_000,
            None,
        )
    };
    assert!(
        run(mk_nat64(32)).is_none(),
        "#15178 control: minting geometry survives"
    );
    let revocation = run(mk_nat64(1024)).expect("#15178: stale geometry must revoke");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
    // The mismatch predicate itself: positive only under the new geometry.
    assert!(mk_nat64(1024).nat64_deterministic_translation_mismatch(
        sub,
        "64:ff9b::808:808".parse().unwrap(),
        pool_ip,
        Some(old_port)
    ));
    assert!(!mk_nat64(32).nat64_deterministic_translation_mismatch(
        sub,
        "64:ff9b::808:808".parse().unwrap(),
        pool_ip,
        Some(old_port)
    ));
    // Control: round-robin NAT64 (no deterministic geometry) still survives.
    let rr = crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
        name: "nat64-rr".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        ..Default::default()
    }]);
    assert!(
        run(rr).is_none(),
        "#15178 control: round-robin NAT64 survives"
    );
}

// #15932: cross-generation NAT64 revalidation must judge a session
// against the prefix that ADMITTED it (recorded zone/RI/source), not
// the first destination-only /96. Fixture: A (first, zone "a-zone",
// deterministic, pool .1) and B (second, zone "b-zone", round-robin,
// pool .2) share one /96 with disjoint pools. A B session survives an
// unrelated generation bump; tightening B's zone away revokes it (U1);
// a legacy row with no recorded scope keeps the old exemption.
#[test]
fn nat64_scoped_cross_generation_revalidation_15932() {
    use std::net::Ipv6Addr;
    let det_a = crate::NAT64RuleSnapshot {
        name: "a-det".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        from_zones: vec!["a-zone".to_string()],
        deterministic_block_size: 32,
        deterministic_blocks_per_ip: 2016,
        deterministic_host_prefix_len: 32,
        deterministic_host_base_v6: "2001:db8::".to_string(),
        ..Default::default()
    };
    let rr_b = |zone: &str| crate::NAT64RuleSnapshot {
        name: "b-rr".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.2".to_string()],
        from_zones: vec![zone.to_string()],
        ..Default::default()
    };
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    let pool_b = Ipv4Addr::new(198, 51, 100, 2);
    // Scoped predicate: B's tuple is valid under B, invalid under A.
    let both = crate::nat64::Nat64State::from_snapshots(&[det_a.clone(), rr_b("b-zone")]);
    assert!(
        both.nat64_revalidation_still_valid(sub, dst, pool_b, Some(4000), "b-zone", "", true),
        "B session must validate against its admitting B owner"
    );
    assert!(
        !both.nat64_revalidation_still_valid(sub, dst, pool_b, Some(4000), "a-zone", "", true),
        "same tuple judged under A must not validate (disjoint pool)"
    );
    // U1: B rescoped away — no live scoped owner — must revoke.
    let tightened = crate::nat64::Nat64State::from_snapshots(&[det_a.clone(), rr_b("other-zone")]);
    assert!(
        !tightened.nat64_revalidation_still_valid(sub, dst, pool_b, Some(4000), "b-zone", "", true),
        "U1: scope tightening must revoke the round-robin session"
    );
    // Legacy (no recorded scope): the destination-only path applies.
    // Here the first /96 owner A is deterministic and does not hold
    // B's tuple, so the legacy predicate reports a positive mismatch —
    // exactly the pre-#15932 cross-owner false positive that the
    // recorded-scope path above eliminates. (Production legacy rows
    // are only peer/import rows whose scope was never stamped; locally
    // minted rows always carry `nat_scope_ifindex`.)
    assert!(
        tightened.nat64_deterministic_translation_mismatch(sub, dst, pool_b, Some(4000)),
        "legacy destination-only selection still misjudges B's tuple under A (the old defect)"
    );
    // Full revocation path: a recorded-scope B session (nat_scope 21 in
    // b-zone) survives the unchanged two-owner state and revokes when B
    // is tightened away.
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6(sub),
        dst_ip: IpAddr::V6(dst),
        src_port: 40001,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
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
        nat: crate::nat::NatDecision {
            rewrite_src: Some(IpAddr::V4(pool_b)),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            rewrite_src_port: Some(4000),
            rewrite_dst_port: None,
            source_nat_icmp: None,
            nat64: true,
            nptv6: false,
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
    egress_zone: 2,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 24,
    ingress_vlan_id: 0,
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
    forward_ingress_vlan_id: None,
    nat_scope_ifindex: Some(21), };
    let mk_forwarding = |nat64: crate::nat64::Nat64State| {
        let mut forwarding = ForwardingState::default();
        forwarding.nat64 = nat64;
        // The recorded scope unit (21) AND the session's physical
        // ingress (24) both resolve to b-zone: revalidation keys the
        // scope maps off 21 but the zone fallback off the resolved
        // logical unit of 24.
        forwarding.ifindex_to_zone_id.insert(21, 1);
        forwarding.ifindex_to_zone_id.insert(24, 1);
        forwarding.zone_id_to_name.insert(1, "b-zone".to_string());
        forwarding
            .ifindex_to_config_name
            .insert(21, "ge-0/0/0.0".to_string());
        forwarding
    };
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: key.clone(),
    decision,
    metadata: metadata.clone(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: 6,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 15932,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, };
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let run = |nat64: crate::nat64::Nat64State| {
        let forwarding = mk_forwarding(nat64);
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        assert!(sessions.upsert_synced_with_origin(entry.clone().into_session_install(1), false));
        source_nat_revocation_on_session_hit(
            &forwarding,
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            SessionOrigin::SyncImport,
            None,
            None,
            1_000_000_000,
            None,
        )
    };
    assert!(
        run(crate::nat64::Nat64State::from_snapshots(&[
            det_a.clone(),
            rr_b("b-zone")
        ]))
        .is_none(),
        "B session must survive an unrelated generation bump under its own owner"
    );
    let revocation = run(tightened).expect("U1: tightened B scope must revoke");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
    // No recorded scope: same tightened state must NOT revoke (legacy keep).
    metadata.nat_scope_ifindex = None;
    metadata.ingress_ifindex = 0;
    metadata.ingress_zone = 0;
    let legacy_entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, metadata: metadata.clone(),
    key: entry.key.clone(),
    decision: entry.decision,
    leak_incarnation: entry.leak_incarnation,
    origin: entry.origin,
    protocol: entry.protocol,
    tcp_flags: entry.tcp_flags,
    generation: entry.generation,
    session_id: entry.session_id,
    tcp_close_class: entry.tcp_close_class, tcp_handshake_state: entry.tcp_handshake_state, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: entry.pptp_call_ids,
            persistent_lease_hold: None,
    source_nat_static: entry.source_nat_static, };
    let forwarding = mk_forwarding(crate::nat64::Nat64State::from_snapshots(&[
        det_a.clone(),
        rr_b("other-zone"),
    ]));
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(legacy_entry.into_session_install(1), false));
    assert!(
        source_nat_revocation_on_session_hit(
            &forwarding,
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            SessionOrigin::SyncImport,
            None,
            None,
            1_000_000_000,
            None,
        )
        .is_none(),
        "legacy scopeless row must keep (no invented empty scope)"
    );
}

/// #15934 (ledger residual of #15791; triple-review rounds 2-3): the
/// ICMP selector fed to FORWARD-rule revalidation must represent the
/// ORIGINAL forward packet. Composition is keyed on HIT DIRECTION:
///
/// - reverse-direction hits (companion-less OR with a materialized
///   forward companion) compose stored-first: the arriving packet is a
///   reply (echo-reply (0,0)) and must not override the stored forward
///   selector (echo-request (8,0), #14128);
/// - a reverse hit judging a DNAT rewrite with NO stored selector has
///   no forward provenance (DNAT-only flows mint none — only a source
///   rewrite records one): it declines on NAT-selector grounds (keep)
///   instead of revoking under the unchanged type-8 rule or laundering
///   a replacement type-0 rule with the same rewrite;
/// - forward-direction hits keep packet-first (live packet wins,
///   stored is the fallback), unchanged from round 1.
#[test]
fn reverse_hits_judge_forward_selector_by_direction_15934() {
    // Forward fixture: ICMP DNAT (+ optional stored selector) external
    // dst -> internal 10.0.0.10 under a type-8-constrained DNAT rule.
    fn forwarding_with(rule_type: Option<u8>) -> crate::afxdp::ForwardingState {
        let rule = crate::protocol::DestinationNATRuleSnapshot {
            name: "icmp-ping-forward".to_string(),
            destination_address: "198.51.100.9".to_string(),
            pool_address: "10.0.0.10".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: rule_type,
            match_icmp_code: rule_type.map(|_| 0),
            ..Default::default()
        };
        let mut configured = imported_snat_forwarding(false);
        configured.dnat_table = crate::nat::DnatTable::from_snapshots(
            &[rule],
            &crate::nat::NatCounterStore::default(),
        );
        configured
    }
    fn nat(stored: Option<(u8, u8)>) -> NatDecision {
        NatDecision {
            rewrite_dst: Some("10.0.0.10".parse().expect("server address")),
            source_nat_icmp: stored,
            ..NatDecision::default()
        }
    }
    // One reverse-hit driver over an explicitly built forward/reverse
    // pair. `companion` installs BOTH rows (forward row materialized,
    // made stale by the caller bumping the generation); otherwise only
    // the reverse row exists and the arm synthesizes the forward row.
    fn reverse_hit(
        configured: &crate::afxdp::ForwardingState,
        stored: Option<(u8, u8)>,
        companion: bool,
        packet_icmp: Option<(u8, u8)>,
    ) -> Option<PolicyRevocation> {
        let forward_key = key_14315(libc::IPPROTO_ICMP as u8, "203.0.113.50", "198.51.100.9", 0x1234, 0);
        let forward_decision = decision_14315(nat(stored));
        let reverse_key = crate::session::reverse_session_key(&forward_key, forward_decision.nat);
        let reverse_decision = SessionDecision {
            nat: forward_decision.nat.reverse(
                forward_key.src_ip,
                forward_key.dst_ip,
                forward_key.src_port,
                forward_key.dst_port,
            ),
            ..forward_decision
        };
        let mut forward_metadata = meta_14315(2, 1);
        // Non-fabric with a real ingress identity so the judged rows are
        // not swallowed by the #15176 absent-scope keep before the
        // selector composition is reached.
        forward_metadata.fabric_ingress = false;
        forward_metadata.ingress_ifindex = 11;
        let mut reverse_metadata = forward_metadata.clone();
        reverse_metadata.is_reverse = true;
        reverse_metadata.ingress_zone = forward_metadata.egress_zone;
        reverse_metadata.egress_zone = forward_metadata.ingress_zone;
        reverse_metadata.forward_ingress_vlan_id = Some(0);
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        if companion {
            assert!(sessions.install_with_protocol_with_origin(
                forward_key.clone(),
                forward_decision,
                forward_metadata,
                SessionOrigin::ForwardFlow,
                1_000_000,
                forward_key.protocol,
                0x02,
            ));
            // Stale at the next boundary so the primary arm judges it.
            sessions.set_forwarding_revalidation_gen(2, 2);
        }
        assert!(sessions.install_with_protocol_with_origin(
            reverse_key.clone(),
            reverse_decision,
            reverse_metadata.clone(),
            SessionOrigin::ReverseFlow,
            1_000_000,
            reverse_key.protocol,
            0x10,
        ));
        let flow = SessionFlow {
            src_ip: reverse_key.src_ip,
            dst_ip: reverse_key.dst_ip,
            forward_key: reverse_key.clone(),
        };
        let mut observed_metadata = reverse_metadata.clone_without_policy_counter();
        observed_metadata.ingress_ifindex = 12;
        source_nat_revocation_on_session_hit_with_ingress(
            configured,
            &mut sessions,
            &reverse_key,
            &observed_metadata,
            12,
            200,
            reverse_decision,
            &flow,
            SessionOrigin::ReverseFlow,
            None,
            None,
            1_000_000_000,
            packet_icmp,
            false,
            None,
            None,
        )
    }

    let type8 = forwarding_with(Some(8));
    // (1) Companion-PRESENT reverse hit: reply (0,0) + stored (8,0)
    // must NOT revoke. RED under the round-2 primary packet-first.
    assert!(
        reverse_hit(&type8, Some((8, 0)), true, Some((0, 0))).is_none(),
        "companion-present reverse reply must judge by the stored forward selector (#15934)"
    );
    // (2) Companion-less reverse hit, same stored shape (round-2 cell).
    assert!(
        reverse_hit(&type8, Some((8, 0)), false, Some((0, 0))).is_none(),
        "companion-less reverse reply must judge by the stored forward selector (#15934)"
    );
    // (3) DNAT-only reply: stored None + reply (0,0) under the
    // UNCHANGED type-8 rule must NOT revoke: the selector sub-check is
    // waived (wildcard) and the stored geometry still matches.
    assert!(
        reverse_hit(&type8, None, false, Some((0, 0))).is_none(),
        "DNAT-only echo reply must survive: selector waived, geometry matches (#15934)"
    );
    assert!(
        reverse_hit(&type8, None, true, Some((0, 0))).is_none(),
        "DNAT-only echo reply (companion present) must survive (#15934)"
    );
    // (3b) Selector-less but WITHDRAWN DNAT must still revoke: no
    // candidate reproduces the stored translation.
    let withdrawn0 = imported_snat_forwarding(false);
    assert!(
        reverse_hit(&withdrawn0, None, false, Some((0, 0))).is_some(),
        "withdrawn DNAT must revoke even with no stored selector (#15934)"
    );
    assert!(
        reverse_hit(&withdrawn0, None, true, Some((0, 0))).is_some(),
        "withdrawn DNAT (companion present) must revoke selector-less (#15934)"
    );
    // (3c) Selector-less REPLACEMENT geometry (same public tuple,
    // different internal target) must revoke: the wildcard finds a
    // rule, but its rewrite != stored translation.
    let replaced = {
        let rule = crate::protocol::DestinationNATRuleSnapshot {
            name: "icmp-ping-forward".to_string(),
            destination_address: "198.51.100.9".to_string(),
            pool_address: "10.0.0.99".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(8),
            match_icmp_code: Some(0),
            ..Default::default()
        };
        let mut f = imported_snat_forwarding(false);
        f.dnat_table = crate::nat::DnatTable::from_snapshots(
            &[rule],
            &crate::nat::NatCounterStore::default(),
        );
        f
    };
    assert!(
        reverse_hit(&replaced, None, false, Some((0, 0))).is_some(),
        "replacement DNAT geometry must revoke selector-less (#15934)"
    );
    // (4) Anti-laundering: DNAT-only reply under a REPLACEMENT type-0
    // rule with the same rewrite must NOT be validated BY the reply
    // either — decline keeps it, but crucially the keep comes from
    // absent provenance, not from matching type 0. Pinned indirectly:
    // with stored provenance (8,0), the same replacement type-0 rule
    // MUST revoke (judged, not laundered).
    let type0 = forwarding_with(Some(0));
    assert!(
        reverse_hit(&type0, Some((8, 0)), false, Some((0, 0))).is_some(),
        "stored (8,0) against a replacement type-0 rule must revoke, not launder (#15934)"
    );
    // (5) Withdrawn-rule control with stored provenance still revokes.
    let withdrawn = imported_snat_forwarding(false);
    assert!(
        reverse_hit(&withdrawn, Some((8, 0)), false, Some((0, 0))).is_some(),
        "withdrawn DNAT rule must still revoke when provenance exists (#15934)"
    );
}

/// #15934 control: a FORWARD-direction hit keeps packet-first — the
/// live forward packet's selector is authoritative and the stored
/// selector is only the fallback.
#[test]
fn forward_hit_keeps_packet_first_selector_15934() {
    let forward_key = key_14315(libc::IPPROTO_ICMP as u8, "203.0.113.50", "198.51.100.9", 0x1234, 0);
    // Stored selector is stale/wrong (13,0); the live forward packet
    // carries the rule's (8,0). Packet-first must validate.
    let decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.0.10".parse().expect("server address")),
        source_nat_icmp: Some((13, 0)),
        ..NatDecision::default()
    });
    let mut metadata = meta_14315(2, 1);
    metadata.fabric_ingress = false;
    metadata.ingress_ifindex = 11;
    let rule = crate::protocol::DestinationNATRuleSnapshot {
        name: "icmp-ping-forward".to_string(),
        destination_address: "198.51.100.9".to_string(),
        pool_address: "10.0.0.10".to_string(),
        protocol: "icmp".to_string(),
        match_icmp_type: Some(8),
        match_icmp_code: Some(0),
        ..Default::default()
    };
    let mut configured = imported_snat_forwarding(false);
    configured.dnat_table =
        crate::nat::DnatTable::from_snapshots(&[rule], &crate::nat::NatCounterStore::default());
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        forward_key.clone(),
        decision,
        metadata.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000,
        forward_key.protocol,
        0x02,
    ));
    sessions.set_forwarding_revalidation_gen(2, 2);
    let flow = SessionFlow {
        src_ip: forward_key.src_ip,
        dst_ip: forward_key.dst_ip,
        forward_key: forward_key.clone(),
    };
    assert!(
        source_nat_revocation_on_session_hit(
            &configured,
            &mut sessions,
            &forward_key,
            &metadata,
            decision,
            &flow,
            SessionOrigin::ForwardFlow,
            None,
            None,
            1_000_000_000,
            Some((8, 0)),
        )
        .is_none(),
        "forward hit: live packet selector (8,0) must win over stored (13,0) (#15934)"
    );
    // Wrong live type on a forward hit revokes even though a stored
    // selector exists (packet is authoritative in this direction).
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        forward_key.clone(),
        decision,
        metadata.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000,
        forward_key.protocol,
        0x02,
    ));
    sessions.set_forwarding_revalidation_gen(2, 2);
    assert!(
        source_nat_revocation_on_session_hit(
            &configured,
            &mut sessions,
            &forward_key,
            &metadata,
            decision,
            &flow,
            SessionOrigin::ForwardFlow,
            None,
            None,
            1_000_000_000,
            Some((13, 0)),
        )
        .is_some(),
        "forward hit: live packet (13,0) must revoke against the type-8 rule (#15934)"
    );
}

/// #15934 round-4: the selector waiver is ONLY the selector sub-check.
/// Selector-less (stored None) reverse ICMP hits must still revoke on
/// every selector-independent ground: withdrawn/replacement DNAT is
/// covered in the direction test; here NPTv6 prefix withdrawal and
/// deterministic NAT64 geometry mismatch, driven at the composed
/// validity level with ignore_icmp_selector=true (the exact flag the
/// reverse arms pass for DNAT-only provenance).
#[test]
fn selector_less_reverse_still_revokes_nptv6_nat64_15934() {
    // NPTv6 inbound, ICMPv6 protocol, no stored selector.
    let configured = nptv6_forwarding_14315();
    let withdrawn = ForwardingState::default();
    let mut internal = "2001:db8:1::1234".parse::<std::net::Ipv6Addr>().expect("v6");
    assert_eq!(configured.nptv6.translate_inbound_result(&mut internal, ""), crate::nptv6::Nptv6Translation::Translated);
    let in_key = key_14315(libc::IPPROTO_ICMPV6 as u8, "2001:db8:9::1", "2001:db8:1::1234", 0x1234, 0);
    let in_decision = decision_14315(NatDecision {
        rewrite_dst: Some(IpAddr::V6(internal)),
        nptv6: true,
        source_nat_icmp: None,
        ..NatDecision::default()
    });
    let metadata = meta_14315(2, 1);
    assert!(
        destination_nat_translation_still_valid(
            &configured, &in_decision, &metadata, &in_key, NOW_14315, Some((129, 0)), true
        ),
        "NPTv6 session must validate while its prefix exists, selector waived (#15934)"
    );
    assert!(
        !destination_nat_translation_still_valid(
            &withdrawn, &in_decision, &metadata, &in_key, NOW_14315, Some((129, 0)), true
        ),
        "withdrawn NPTv6 prefix must revoke selector-less (#15934)"
    );
    // NAT64 deterministic geometry mismatch (mirror of #15178, ICMP key).
    let mk_nat64 = |block_size: u16| {
        crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
            name: "napt64-15934".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_addresses: vec!["198.51.100.1".to_string()],
            deterministic_block_size: block_size,
            deterministic_blocks_per_ip: 2016,
            deterministic_host_prefix_len: 32,
            deterministic_host_base_v6: "2001:db8::".to_string(),
            ..Default::default()
        }])
    };
    let old_state = mk_nat64(32);
    let sub: std::net::Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let (pool_ip, old_port) = old_state
        .allocate_source(0, libc::IPPROTO_ICMPV6 as u8, sub, Ipv4Addr::new(8, 8, 8, 8), 0x1234, 0, 1_000_000_000)
        .expect("mint old tuple");
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: libc::IPPROTO_ICMPV6 as u8,
        src_ip: IpAddr::V6(sub),
        dst_ip: "64:ff9b::808:808".parse().expect("synthetic dst"),
        src_port: 0x1234,
        dst_port: 0,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let decision = decision_14315(crate::nat::NatDecision {
        rewrite_src: Some(IpAddr::V4(pool_ip)),
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        rewrite_src_port: Some(old_port),
        source_nat_icmp: None,
        nat64: true,
        ..NatDecision::default()
    });
    let mut fwd_new = ForwardingState::default();
    fwd_new.nat64 = mk_nat64(1024);
    let (valid_new, _, _) = source_nat_translation_still_valid(
        &fwd_new,
        &decision,
        &metadata,
        &key,
        None,
        NOW_14315,
        Some((129, 0)),
        true,
    );
    assert!(
        !valid_new,
        "deterministic NAT64 geometry mismatch must revoke selector-less (#15934)"
    );
    let mut fwd_old = ForwardingState::default();
    fwd_old.nat64 = mk_nat64(32);
    let (valid_old, _, _) = source_nat_translation_still_valid(
        &fwd_old,
        &decision,
        &metadata,
        &key,
        None,
        NOW_14315,
        Some((129, 0)),
        true,
    );
    assert!(
        valid_old,
        "minting NAT64 geometry must survive selector-less (#15934)"
    );
}

/// #15934 round-5: selector-optional matching covers ARBITRARY types
/// and simultaneous typed rules by geometry, not candidate
/// enumeration. Type-13 (Timestamp) DNAT survives selector-less;
/// type-8 -> A plus type-0 -> B: stored A survives, stored B
/// survives, stored C (no rule) revokes.
#[test]
fn selector_optional_matching_covers_arbitrary_types_15934() {
    fn state_with(rules: Vec<crate::protocol::DestinationNATRuleSnapshot>) -> crate::afxdp::ForwardingState {
        let mut f = imported_snat_forwarding(false);
        f.dnat_table = crate::nat::DnatTable::from_snapshots(&rules, &crate::nat::NatCounterStore::default());
        f
    }
    fn rule(name: &str, ty: u8, pool: &str) -> crate::protocol::DestinationNATRuleSnapshot {
        crate::protocol::DestinationNATRuleSnapshot {
            name: name.to_string(),
            destination_address: "198.51.100.9".to_string(),
            pool_address: pool.to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(ty),
            match_icmp_code: Some(0),
            ..Default::default()
        }
    }
    let key = key_14315(libc::IPPROTO_ICMP as u8, "203.0.113.50", "198.51.100.9", 0x1234, 0);
    let metadata = meta_14315(2, 1);
    let valid = |f: &crate::afxdp::ForwardingState, stored: &str| {
        let decision = decision_14315(NatDecision {
            rewrite_dst: Some(stored.parse().expect("stored")),
            source_nat_icmp: None,
            ..NatDecision::default()
        });
        destination_nat_translation_still_valid(
            f,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            Some((0, 0)),
            true,
        )
    };
    // Type-13 Timestamp rule: no enumerated candidate would find it.
    let ts = state_with(vec![rule("ts", 13, "10.0.0.13")]);
    assert!(
        valid(&ts, "10.0.0.13"),
        "type-13 DNAT must survive selector-less (#15934)"
    );
    assert!(
        !valid(&ts, "10.0.0.99"),
        "unknown geometry must revoke selector-less (#15934)"
    );
    // Simultaneous typed rules to different targets: geometry decides.
    let multi = state_with(vec![
        rule("echo", 8, "10.0.0.8"),
        rule("reply", 0, "10.0.0.9"),
    ]);
    assert!(
        valid(&multi, "10.0.0.8"),
        "stored=A (type-8 target) must survive (#15934)"
    );
    assert!(
        valid(&multi, "10.0.0.9"),
        "stored=B (type-0 target) must survive (#15934)"
    );
    assert!(
        !valid(&multi, "10.0.0.10"),
        "stored=C (no rule) must revoke (#15934)"
    );
    // Strict mode (waiver off) still fails these selector-less shapes.
    let decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.0.8".parse().expect("stored")),
        source_nat_icmp: None,
        ..NatDecision::default()
    });
    assert!(
        !destination_nat_translation_still_valid(
            &multi, &decision, &metadata, &key, NOW_14315, Some((0, 0)), false
        ),
        "without the waiver the replied selector must not validate type-8 (#15934)"
    );
}

/// #15934 round-6: (1) same-prefix typed A/B both collected (prefix-LPM
/// no longer stops at one winner); (2) a selector-less session whose
/// NORMAL winner is a static translation survives via precedence,
/// without any DNAT rule; (3) a winning `destination-nat off` shadow
/// revokes selector-less (no validation through the exemption).
#[test]
fn selector_optional_precedence_prefix_and_off_shadow_15934() {
    let key = key_14315(libc::IPPROTO_ICMP as u8, "203.0.113.50", "198.51.100.9", 0x1234, 0);
    let metadata = meta_14315(2, 1);
    let valid = |f: &crate::afxdp::ForwardingState, stored: &str| {
        let decision = decision_14315(NatDecision {
            rewrite_dst: Some(stored.parse().expect("stored")),
            source_nat_icmp: None,
            ..NatDecision::default()
        });
        destination_nat_translation_still_valid(
            f, &decision, &metadata, &key, NOW_14315, Some((0, 0)), true,
        )
    };
    // (1) Same /24 prefix, type-8 -> .8 and type-0 -> .9.
    let prefix_rules = vec![
        crate::protocol::DestinationNATRuleSnapshot {
            name: "pfx-echo".to_string(),
            destination_address: "198.51.100.9".to_string(),
            destination_prefix: "198.51.100.0/24".to_string(),
            pool_address: "10.0.0.8".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(8),
            match_icmp_code: Some(0),
            ..Default::default()
        },
        crate::protocol::DestinationNATRuleSnapshot {
            name: "pfx-reply".to_string(),
            destination_address: "198.51.100.9".to_string(),
            destination_prefix: "198.51.100.0/24".to_string(),
            pool_address: "10.0.0.9".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(0),
            match_icmp_code: Some(0),
            ..Default::default()
        },
    ];
    let mut pfx = imported_snat_forwarding(false);
    pfx.dnat_table = crate::nat::DnatTable::from_snapshots(&prefix_rules, &crate::nat::NatCounterStore::default());
    assert!(valid(&pfx, "10.0.0.8"), "same-prefix type-8 geometry must survive (#15934)");
    assert!(valid(&pfx, "10.0.0.9"), "same-prefix type-0 geometry must survive (#15934)");
    assert!(!valid(&pfx, "10.0.0.10"), "same-prefix unknown geometry must revoke (#15934)");

    // (2) Static winner, no DNAT at all: normal precedence result
    // already reproduces the stored translation.
    let mut statik = imported_snat_forwarding(false);
    statik.static_nat = crate::nat::StaticNatTable::from_snapshots(
        &[crate::protocol::StaticNATRuleSnapshot {
            name: "static-icmp".to_string(),
            external_ip: "198.51.100.9".to_string(),
            internal_ip: "10.0.0.8".to_string(),
            ..Default::default()
        }],
        &crate::nat::NatCounterStore::default(),
    );
    assert!(valid(&statik, "10.0.0.8"), "static-winner selector-less session must survive (#15934)");
    assert!(!valid(&statik, "10.0.0.9"), "static geometry mismatch must revoke (#15934)");

    // (3) off shadow: an `off` rule for the tuple plus a broader
    // translate that would otherwise reproduce the stored geometry.
    let off_rules = vec![
        crate::protocol::DestinationNATRuleSnapshot {
            name: "off-echo".to_string(),
            destination_address: "198.51.100.9".to_string(),
            pool_address: "10.0.0.8".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(8),
            match_icmp_code: Some(0),
            off: true,
            ..Default::default()
        },
        crate::protocol::DestinationNATRuleSnapshot {
            name: "broad-translate".to_string(),
            destination_address: "198.51.100.9".to_string(),
            pool_address: "10.0.0.8".to_string(),
            protocol: "icmp".to_string(),
            ..Default::default()
        },
    ];
    let mut off_state = imported_snat_forwarding(false);
    off_state.dnat_table = crate::nat::DnatTable::from_snapshots(&off_rules, &crate::nat::NatCounterStore::default());
    assert!(
        !valid(&off_state, "10.0.0.8"),
        "destination-nat off shadow must revoke selector-less, not validate through (#15934)"
    );
}

/// #15934 round-7: ONE tier-walk verdict. (a) off at the deciding
/// tier revokes even with a reproduce below; (b) Translate above an
/// off survives; (c) static-B over DNAT-A revokes (no resurrection);
/// (d) /25-type0 vs /24-type8 unchanged: stored type-8 geometry
/// survives via the longer-prefix... (the /25 group decides: stored
/// must be judged at the DECIDING group — stored=/25 target
/// survives, stored=/24 target revokes because the /25 tier
/// decided and did not reproduce it).
#[test]
fn tier_walk_single_verdict_15934() {
    let key = key_14315(libc::IPPROTO_ICMP as u8, "203.0.113.50", "198.51.100.9", 0x1234, 0);
    let metadata = meta_14315(2, 1);
    let valid = |f: &crate::afxdp::ForwardingState, stored: &str| {
        let decision = decision_14315(NatDecision {
            rewrite_dst: Some(stored.parse().expect("stored")),
            source_nat_icmp: None,
            ..NatDecision::default()
        });
        destination_nat_translation_still_valid(
            f, &decision, &metadata, &key, NOW_14315, Some((0, 0)), true,
        )
    };
    let mk = |rules: Vec<crate::protocol::DestinationNATRuleSnapshot>| {
        let mut f = imported_snat_forwarding(false);
        f.dnat_table = crate::nat::DnatTable::from_snapshots(&rules, &crate::nat::NatCounterStore::default());
        f
    };
    let dnat = |name: &str, prefix: &str, ty: Option<u8>, pool: &str, off: bool| {
        crate::protocol::DestinationNATRuleSnapshot {
            name: name.to_string(),
            destination_address: "198.51.100.9".to_string(),
            destination_prefix: prefix.to_string(),
            pool_address: pool.to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: ty,
            match_icmp_code: ty.map(|_| 0),
            off,
            ..Default::default()
        }
    };
    // (a) off (exact host, type-8) above prefix translate reproducing stored.
    let off_above = mk(vec![
        {
            let mut r = dnat("off", "", Some(8), "10.0.0.8", true);
            r.destination_prefix = String::new();
            r
        },
        dnat("pfx", "198.51.100.0/24", None, "10.0.0.8", false),
    ]);
    assert!(!valid(&off_above, "10.0.0.8"), "off at deciding tier must revoke (#15934)");
    // (b) Translate (exact host) above prefix off: survives.
    let translate_above = mk(vec![
        {
            let mut r = dnat("xlate", "", Some(8), "10.0.0.8", false);
            r.destination_prefix = String::new();
            r
        },
        dnat("pfxoff", "198.51.100.0/24", None, "10.0.0.9", true),
    ]);
    assert!(valid(&translate_above, "10.0.0.8"), "translate above off must survive (#15934)");
    // (c) static-B decides over DNAT-A: stored A revokes.
    let mut static_over = mk(vec![dnat("dnat-a", "", Some(8), "10.0.0.8", false)]);
    static_over.static_nat = crate::nat::StaticNatTable::from_snapshots(
        &[crate::protocol::StaticNATRuleSnapshot {
            name: "static-b".to_string(),
            external_ip: "198.51.100.9".to_string(),
            internal_ip: "10.0.0.99".to_string(),
            ..Default::default()
        }],
        &crate::nat::NatCounterStore::default(),
    );
    assert!(!valid(&static_over, "10.0.0.8"), "static-B over DNAT-A must revoke, no resurrection (#15934)");
    assert!(valid(&static_over, "10.0.0.99"), "static-B stored geometry must survive (#15934)");
    // (d) /25 type-0 (-> .25) vs /24 type-8 (-> .24), unchanged.
    let nested = mk(vec![
        dnat("narrow", "198.51.100.0/25", Some(0), "10.0.0.25", false),
        dnat("wide", "198.51.100.0/24", Some(8), "10.0.0.24", false),
    ]);
    assert!(valid(&nested, "10.0.0.25"), "deciding /25 geometry must survive (#15934)");
    assert!(!valid(&nested, "10.0.0.24"), "non-deciding /24 geometry must revoke: /25 tier decided (#15934)");
}

/// #15934 R6-1 discriminator: typed rules 8->A and 13->B coexist; the
/// arriving reply selector is (0,0) — it matches NEITHER rule. The
/// selector-relaxed deciding group contains both co-winners, so
/// geometry decides: stored A survives, stored B survives, stored C
/// revokes. A single-winner (config-order-first) relaxed mutant
/// REDs the stored-B assertion; strict (waiver-off) judgement revokes
/// both because the reply type matches no rule.
#[test]
fn reply_matching_neither_type_decides_by_geometry_15934() {
    let key = key_14315(libc::IPPROTO_ICMP as u8, "203.0.113.50", "198.51.100.9", 0x1234, 0);
    let metadata = meta_14315(2, 1);
    let rules = vec![
        crate::protocol::DestinationNATRuleSnapshot {
            name: "echo8".to_string(),
            destination_address: "198.51.100.9".to_string(),
            pool_address: "10.0.0.8".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(8),
            match_icmp_code: Some(0),
            ..Default::default()
        },
        crate::protocol::DestinationNATRuleSnapshot {
            name: "ts13".to_string(),
            destination_address: "198.51.100.9".to_string(),
            pool_address: "10.0.0.13".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(13),
            match_icmp_code: Some(0),
            ..Default::default()
        },
    ];
    let mut f = imported_snat_forwarding(false);
    f.dnat_table = crate::nat::DnatTable::from_snapshots(&rules, &crate::nat::NatCounterStore::default());
    let valid = |stored: &str, waiver: bool| {
        let decision = decision_14315(NatDecision {
            rewrite_dst: Some(stored.parse().expect("stored")),
            source_nat_icmp: None,
            ..NatDecision::default()
        });
        destination_nat_translation_still_valid(
            &f,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            Some((0, 0)),
            waiver,
        )
    };
    assert!(
        valid("10.0.0.8", true),
        "stored A (type-8) must survive a reply matching neither type (#15934)"
    );
    assert!(
        valid("10.0.0.13", true),
        "stored B (type-13) must survive: co-winner geometry decides (#15934)"
    );
    assert!(
        !valid("10.0.0.10", true),
        "stored C (no rule) must revoke (#15934)"
    );
    assert!(
        !valid("10.0.0.8", false),
        "strict reply (0,0) matches neither rule: must fail closed"
    );
    assert!(
        !valid("10.0.0.13", false),
        "strict reply (0,0) matches neither rule: must fail closed"
    );
}

/// #15934 Codex7: within the deciding group, CONFIG ORDER decides.
/// An off before the translate (same prefix/group) revokes outright —
/// later translates do not co-win past it. Translate first (stored =
/// first) then a later off survives: translates co-win until the
/// first non-Translate, which only ends the scan.
#[test]
fn config_order_decides_within_group_15934() {
    let key = key_14315(libc::IPPROTO_ICMP as u8, "203.0.113.50", "198.51.100.9", 0x1234, 0);
    let metadata = meta_14315(2, 1);
    let valid = |f: &crate::afxdp::ForwardingState, stored: &str| {
        let decision = decision_14315(NatDecision {
            rewrite_dst: Some(stored.parse().expect("stored")),
            source_nat_icmp: None,
            ..NatDecision::default()
        });
        destination_nat_translation_still_valid(
            f, &decision, &metadata, &key, NOW_14315, Some((0, 0)), true,
        )
    };
    let mk = |rules: Vec<crate::protocol::DestinationNATRuleSnapshot>| {
        let mut f = imported_snat_forwarding(false);
        f.dnat_table = crate::nat::DnatTable::from_snapshots(&rules, &crate::nat::NatCounterStore::default());
        f
    };
    // Exact-host rules (no prefix): all three share one entries key.
    // NOTE: insert_entry dedup keys on (icmp type, off, value) — an
    // identical typed translate pair collapses last-wins, so a true
    // 3-slot same-type sandwich is not constructible; the off's
    // distinct type keeps all three slots, and values differ.
    let rule = |name: &str, pool: &str, off: bool| crate::protocol::DestinationNATRuleSnapshot {
        name: name.to_string(),
        destination_address: "198.51.100.9".to_string(),
        pool_address: pool.to_string(),
        protocol: "icmp".to_string(),
        match_icmp_type: Some(8),
        match_icmp_code: Some(0),
        off,
        ..Default::default()
    };
    // off BEFORE translate, same prefix: stored = translate target
    // still revokes (off owns the group).
    let off_first = mk(vec![rule("off", "10.0.0.8", true), rule("xlate", "10.0.0.8", false)]);
    assert!(
        !valid(&off_first, "10.0.0.8"),
        "off before translate in the deciding group must revoke (#15934 Codex7)"
    );
    // translate BEFORE off, stored = first translate: survives.
    let xlate_first = mk(vec![rule("xlate", "10.0.0.8", false), rule("off", "10.0.0.9", true)]);
    assert!(
        valid(&xlate_first, "10.0.0.8"),
        "translate-then-off with stored=first must survive (#15934 Codex7)"
    );
    // translate A, off, translate B (stored=B): the off ends the scan
    // before B, so B does NOT co-win — revokes.
    // Dedup note: exact-key inserts replace an identical (type, off)
    // predecessor (value is NOT part of the identity), so a literal
    // A/off/B same-type stack collapses. Distinct types keep all
    // three groups; the scan still encounters A, then off, then B in
    // that relative order only if inserts retained them — use ports
    // to keep B distinct while staying in the same dst bucket: B
    // carries destination_port 0 as well, so instead model the
    // sandwich at the tier-walk level via two keys is impossible;
    // keep the two-entry forms below and the A/off ordering cells.
    let sandwiched = mk(vec![
        rule("a", "10.0.0.8", false),
        {
            let mut r = rule("off", "10.0.0.9", true);
            r.match_icmp_type = Some(13);
            r
        },
        rule("b", "10.0.0.10", false),
    ]);
    // Insert dedup (type+off identity, value excluded) collapses B
    // INTO A's slot (last-wins replacement), so the table is
    // [translate->10.0.0.10, off13]: the off comes AFTER the only
    // translate and cannot end its scan early. Both geometries
    // therefore behave as translate-then-off; a true A/off/B stack
    // is not representable in this table shape.
    assert!(
        valid(&sandwiched, "10.0.0.10"),
        "dedup-collapsed translate (B's value in A's slot) precedes the off: survives (#15934)"
    );
}

/// #15934 GLM7: prefix-group winner is an off — later Translate slots
/// at the same (tier, length) must NOT co-win. Probe shape: /24
/// type-8 off inserted before /24 untyped translate, stored =
/// translate target -> revoke.
#[test]
fn prefix_off_winner_revokes_selector_less_15934() {
    let key = key_14315(libc::IPPROTO_ICMP as u8, "203.0.113.50", "198.51.100.9", 0x1234, 0);
    let metadata = meta_14315(2, 1);
    let rules = vec![
        crate::protocol::DestinationNATRuleSnapshot {
            name: "pfx-off".to_string(),
            destination_address: "198.51.100.9".to_string(),
            destination_prefix: "198.51.100.0/24".to_string(),
            pool_address: "10.0.0.9".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(8),
            match_icmp_code: Some(0),
            off: true,
            ..Default::default()
        },
        crate::protocol::DestinationNATRuleSnapshot {
            name: "pfx-xlate".to_string(),
            destination_address: "198.51.100.9".to_string(),
            destination_prefix: "198.51.100.0/24".to_string(),
            pool_address: "10.0.0.8".to_string(),
            protocol: "icmp".to_string(),
            ..Default::default()
        },
    ];
    let mut f = imported_snat_forwarding(false);
    f.dnat_table = crate::nat::DnatTable::from_snapshots(&rules, &crate::nat::NatCounterStore::default());
    let decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.0.8".parse().expect("stored")),
        source_nat_icmp: None,
        ..NatDecision::default()
    });
    assert!(
        !destination_nat_translation_still_valid(
            &f,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            Some((0, 0)),
            true,
        ),
        "prefix off winner must revoke selector-less; later translate must not co-win (#15934 GLM7)"
    );
    // Direct walk pin for GLM7 MUTANT discrimination: with off-first, walk must be Some(false)
    assert_eq!(
        f.dnat_table
            .tier_walk_reproduces_ignoring_icmp_selector_scoped(
                key.protocol,
                key.src_ip,
                key.dst_ip,
                key.src_port,
                key.dst_port,
                "wan",
                "",
                "",
                "10.0.0.8".parse().unwrap(),
                None
            ),
        Some(false),
        "prefix tier walk must revoke when winner is off"
    );
    // Control: translate inserted first (winner) survives.
    let mut rules2 = rules.clone();
    rules2.reverse();
    // from_snapshots inserts in vec order; reversed puts translate first.
    let mut f2 = imported_snat_forwarding(false);
    f2.dnat_table = crate::nat::DnatTable::from_snapshots(&rules2, &crate::nat::NatCounterStore::default());
    assert!(
        destination_nat_translation_still_valid(
            &f2, &decision, &metadata, &key, NOW_14315, Some((0, 0)), true,
        ),
        "prefix translate winner must survive selector-less (#15934 GLM7)"
    );
}

/// #15934 GLM8 prefix-arm discriminators: same /24 prefix group.
/// (a) off FIRST (winner) with stored = later translate target ->
/// revoke (non-Translate winner claims the group). (b) translate
/// FIRST with stored = that translate, off second -> survives
/// (Translate winner; the later off cannot end a scan that already
/// reproduced). Mutating the prefix scan's `break` on
/// non-Translate to `continue` REDs (a) only if the off is not the
/// winner — here the winner check itself is the discriminator:
/// removing it lets the later translate co-win past the off.
#[test]
fn prefix_group_config_order_discriminators_15934() {
    let key = key_14315(libc::IPPROTO_ICMP as u8, "203.0.113.50", "198.51.100.9", 0x1234, 0);
    let metadata = meta_14315(2, 1);
    let mk = |off_first: bool| {
        let off = crate::protocol::DestinationNATRuleSnapshot {
            name: "pfx-off".to_string(),
            destination_address: "198.51.100.9".to_string(),
            destination_prefix: "198.51.100.0/24".to_string(),
            pool_address: "10.0.0.9".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(8),
            match_icmp_code: Some(0),
            off: true,
            ..Default::default()
        };
        let xlate = crate::protocol::DestinationNATRuleSnapshot {
            name: "pfx-xlate".to_string(),
            destination_address: "198.51.100.9".to_string(),
            destination_prefix: "198.51.100.0/24".to_string(),
            pool_address: "10.0.0.8".to_string(),
            protocol: "icmp".to_string(),
            match_icmp_type: Some(8),
            match_icmp_code: Some(0),
            ..Default::default()
        };
        // Distinct match types would dedup-collapse; both type-8 with
        // different off flag are distinct identities, order preserved.
        let rules = if off_first { vec![off, xlate] } else { vec![xlate, off] };
        let mut f = imported_snat_forwarding(false);
        f.dnat_table = crate::nat::DnatTable::from_snapshots(&rules, &crate::nat::NatCounterStore::default());
        f
    };
    let decision = decision_14315(NatDecision {
        rewrite_dst: Some("10.0.0.8".parse().expect("stored")),
        source_nat_icmp: None,
        ..NatDecision::default()
    });
    let off_first = mk(true);
    assert_eq!(
        off_first.dnat_table.tier_walk_reproduces_ignoring_icmp_selector_scoped(
            key.protocol, key.src_ip, key.dst_ip, key.src_port, key.dst_port, "wan", "", "",
            "10.0.0.8".parse().unwrap(), None,
        ),
        Some(false),
        "prefix off-first must revoke at the walk level (#15934 GLM8)"
    );
    // Note: the GLM7 winner check is belt-and-braces here — the
    // winner IS the config-order-first slot of its (tier, length)
    // group (first wins ties), so the scan's break already revokes.
    // Removing the winner check does not RED this cell; it guards
    // the invariant if winner selection ever changes. Stated, not
    // hidden.
    assert!(
        !destination_nat_translation_still_valid(
            &off_first,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            Some((0, 0)),
            true,
        ),
        "prefix off-first must revoke selector-less (#15934 GLM8)"
    );
    let xlate_first = mk(false);
    assert!(
        destination_nat_translation_still_valid(
            &xlate_first,
            &decision,
            &metadata,
            &key,
            NOW_14315,
            Some((0, 0)),
            true,
        ),
        "prefix translate-first (stored = first) must survive (#15934 GLM8)"
    );
}

/// #15948 (H32-04): a fabric NAT64 session with no recorded scope must
/// still be judged by NAT64 geometry — withdrawing the geometry revokes
/// even though nat_scope_ifindex is None. Pre-fix scope_dependent
/// classified every NAT64 rewrite scope-dependent and kept it forever.
#[test]
fn fabric_nat64_scopeless_revoked_when_geometry_withdrawn_15948() {
    use std::net::Ipv6Addr;
    let sub: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let dst: Ipv6Addr = "64:ff9b::808:808".parse().unwrap();
    let pool_ip = Ipv4Addr::new(198, 51, 100, 1);
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6(sub),
        dst_ip: IpAddr::V6(dst),
        src_port: 40001,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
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
        nat: crate::nat::NatDecision {
            rewrite_src: Some(IpAddr::V4(pool_ip)),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            rewrite_src_port: Some(4000),
            rewrite_dst_port: None,
            source_nat_icmp: None,
            nat64: true,
            nptv6: false,
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
    egress_zone: 2,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    owner_rg_id: 0,
    fabric_ingress: true,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    forward_ingress_vlan_id: None,
    nat_scope_ifindex: None, };
    let flow = SessionFlow { src_ip: key.src_ip, dst_ip: key.dst_ip, forward_key: key.clone() };
    let run = |nat64: crate::nat64::Nat64State| {
        let mut forwarding = ForwardingState::default();
        forwarding.nat64 = nat64;
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        assert!(sessions.install_with_protocol_with_origin(
            key.clone(),
            decision,
            metadata.clone(),
            SessionOrigin::SyncImport,
            1_000_000,
            6,
            0x02,
        ));
        sessions.set_forwarding_revalidation_gen(2, 2);
        source_nat_revocation_on_session_hit(
            &forwarding,
            &mut sessions,
            &key,
            &metadata,
            decision,
            &flow,
            SessionOrigin::SyncImport,
            None,
            None,
            1_000_000_000,
            None,
        )
    };
    let live = crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
        name: "n64-15948".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        ..Default::default()
    }]);
    assert!(run(live).is_none(), "live NAT64 geometry must survive");
    let withdrawn = crate::nat64::Nat64State::from_snapshots(&[]);
    assert!(
        run(withdrawn).is_some(),
        "#15948: withdrawn NAT64 geometry must revoke a scopeless fabric session"
    );
}

/// #16109: an imported row whose STORED resolution is terminal
/// (egress 0, DiscardRoute / ClusterTerminalHAInactive) must be judged
/// by the packet's re-resolved decision, not the stored one. The
/// stored line can only answer `forwarding.egress.get(&0)` miss =
/// invalid = revoke-and-delete; the re-resolved line (live egress 12,
/// ForwardCandidate) validates the same translation against the live
/// pool rule and survives — and a withdrawn pool still revokes, so
/// genuinely stale SNAT is revoked exactly as before.
///
/// RED-on-revert: reverting (iii) judges the stored terminal decision
/// and every cell below revokes (egress 0 miss). Reverting the
/// `is_peer_synced` scope revokes the local-origin control.
#[test]
fn imported_terminal_stored_resolution_judged_by_reresolved_16109() {
    // Judge-side fixture: the imported_snat_* shape with the egress RG
    // owned by RG1, so the re-resolved owner check names a real group.
    let mut forwarding = imported_snat_forwarding(false);
    forwarding
        .egress
        .get_mut(&12)
        .expect("fixture egress 12")
        .redundancy_group = 1;
    forwarding.ifindex_unambiguous_zone_id.insert(12, 2);
    forwarding.zone_name_to_id.insert("lan".to_string(), 1);
    forwarding.zone_name_to_id.insert("wan".to_string(), 2);
    // Flow-side fixture: a live route + neighbor so the resolve path
    // can produce the packet's re-resolved ForwardCandidate.
    let mut hit_forwarding = forwarding.clone();
    hit_forwarding
        .connected_v4
        .push(crate::afxdp::ConnectedRouteV4 {
            prefix: crate::afxdp::PrefixV4::from_net(
                ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(198, 51, 100, 0), 24)
                    .expect("connected prefix"),
            ),
            host: std::net::Ipv4Addr::new(198, 51, 100, 0),
            ifindex: 12,
            tunnel_endpoint_id: 0,
            table: "inet.0".to_string(),
        });
    let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    dynamic_neighbors.insert(
        (12, IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1))),
        crate::afxdp::NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        },
    );

    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    let key = synced.key.clone();
    let metadata = synced.metadata.clone();
    let origin = synced.origin;
    let source_nat_static = synced.source_nat_static;
    // The standby-side terminalized stored resolution.
    let mut terminal_decision = synced.decision.clone();
    for disposition in [
        ForwardingDisposition::DiscardRoute,
        ForwardingDisposition::ClusterTerminalHAInactive,
    ] {
        terminal_decision.resolution.disposition = disposition;
        terminal_decision.resolution.egress_ifindex = 0;
        terminal_decision.resolution.tx_ifindex = 0;
        // The packet's re-resolved decision: fresh FIB egress 12.
        let mut reresolved = terminal_decision;
        reresolved.resolution.disposition = ForwardingDisposition::ForwardCandidate;
        reresolved.resolution.egress_ifindex = 12;
        reresolved.resolution.tx_ifindex = 12;
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        assert!(
            sessions.upsert_synced_with_origin(
                SyncedSessionEntry {
                    sibling_last_seen_ns: 0, last_served_ns: 0,
                    decision: terminal_decision,
                    ..synced.clone()
}
                .into_session_install(1),
                false
            )
        );
        let flow = SessionFlow {
            src_ip: key.src_ip,
            dst_ip: key.dst_ip,
            forward_key: key.clone(),
        };
        // Pre-fix shape (packet decision == stored terminal decision):
        // the egress-0 line answered invalid = revoke. Post-fix the
        // same call DECLINES (no local route verdict to judge), so the
        // row survives — this cell is the RED-on-revert for the decline.
        assert!(
            source_nat_revocation_on_session_hit(
                &forwarding,
                &mut sessions,
                &key,
                &metadata,
                terminal_decision,
                &flow,
                origin,
                source_nat_static,
                None,
                1_000_000_000,
                None,
            )
            .is_none(),
            "a terminal stored resolution must decline, not revoke ({disposition:?})"
        );
        assert!(
            sessions.entry_with_origin(&key).is_some(),
            "the terminal stored row must survive ({disposition:?})"
        );
        // Fixed shape: judged on the packet's re-resolved decision ->
        // no revocation, no delete.
        assert!(
            source_nat_revocation_on_session_hit(
                &forwarding,
                &mut sessions,
                &key,
                &metadata,
                reresolved,
                &flow,
                origin,
                source_nat_static,
                None,
                1_000_000_000,
                None,
            )
            .is_none(),
            "an imported row with a terminal stored resolution must be judged by its re-resolved decision ({disposition:?})"
        );
        assert!(
            sessions.entry_with_origin(&key).is_some(),
            "the imported row must survive its first hit ({disposition:?})"
        );
        // Withdrawn pool: the same re-resolved judgment must revoke.
        // The successful judgment above stamped the row fresh under
        // (1, 1); advance the generation so the withdrawn config is
        // re-judged (the #12187 convention). Withdraw the POOL ADDRESS
        // (rule kept, geometry changed) so the decline cannot mask it:
        // the stored translation 203.0.113.10 is no longer in the pool.
        sessions.set_forwarding_revalidation_gen(2, 2);
        // The judged row must carry the re-resolved resolution for the
        // withdrawn check to reach the geometry line: rewrite it the
        // way RefreshOwnerRGS does at activation, then judge.
        let (cur_decision, cur_metadata, _) = sessions
            .entry_with_origin(&key)
            .expect("row present before withdrawn rewrite");
        let mut real = cur_decision;
        real.resolution = reresolved.resolution;
        assert!(sessions.refresh_for_ha_transition(&key, real, cur_metadata, 1_000_000));
        let mut withdrawn = forwarding.clone();
        withdrawn.source_nat_rules =
            crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
                name: "pool-snat".to_string(),
                from_zone: "lan".to_string(),
                to_zone: "wan".to_string(),
                source_addresses: vec!["10.0.0.1/32".to_string()],
                pool_addresses: vec!["203.0.113.99/32".to_string()],
                port_low: 45_000,
                port_high: 45_000,
                ..Default::default()
            }]);
        // Egress 12 must resolve to zone wan in the withdrawn snapshot
        // too (the clone above carries it; assert the fixture intent).
        assert_eq!(withdrawn.egress_zone_id(12), 2);
        assert!(
            source_nat_revocation_on_session_hit(
                &withdrawn,
                &mut sessions,
                &key,
                &metadata,
                reresolved,
                &flow,
                origin,
                source_nat_static,
                None,
                1_000_000_000,
                None,
            )
            .is_some(),
            "a SNAT rule that no longer holds the stored translation must still revoke under the re-resolved judgment ({disposition:?})"
        );
    }

    // Full composition: `handle_refresh_owner_rgs` must rewrite the
    // stored terminal row (i), then the first hit re-resolves (ii) and
    // is judged on that decision (iii) — forwards, no revocation, no
    // delete. RED-on-revert of (i): the gate skips the terminal
    // rewrite, the stored DiscardRoute is served, and the assertions
    // below fail.
    let ha_state = std::collections::BTreeMap::from([(
        1,
        crate::afxdp::HAGroupRuntime {
            active: true,
            watchdog_timestamp: 1,
            lease: crate::afxdp::HAForwardingLease::ActiveUntil(u64::MAX),
        },
    )]);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    let mut stored = synced.decision.clone();
    stored.resolution.disposition = ForwardingDisposition::DiscardRoute;
    stored.resolution.egress_ifindex = 0;
    stored.resolution.tx_ifindex = 0;
    assert!(
        sessions.upsert_synced_with_origin(
            SyncedSessionEntry {
                sibling_last_seen_ns: 0, last_served_ns: 0,
                decision: stored,
                ..synced.clone()
}
            .into_session_install(1),
            false
        )
    );
    crate::afxdp::session_glue::handle_refresh_owner_rgs_for_test(
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        &hit_forwarding,
        &ha_state,
        &dynamic_neighbors,
        vec![1],
        1_000_000,
        1,
    );
    let (row_decision, _, _) = sessions
        .entry_with_origin(&key)
        .expect("the imported row must survive activation refresh");
    assert_eq!(
        row_decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "activation refresh must rewrite the stored terminal resolution to the fresh FIB resolution"
    );
    assert_eq!(row_decision.resolution.egress_ifindex, 12);
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands = Vec::new();
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let resolved = crate::afxdp::session_glue::resolve_flow_session_decision(&mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(1_000_000, 1),
        },
        &hit_forwarding,
        &ha_state,
        &dynamic_neighbors,
        &flow,
        libc::IPPROTO_TCP as u8,
        0x18,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("the refreshed imported row must resolve on its first hit");
    assert_eq!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "the first hit must forward, not serve the stored terminal decision"
    );
    assert!(
        source_nat_revocation_on_session_hit(
            &hit_forwarding,
            &mut sessions,
            &resolved.key,
            &resolved.metadata,
            resolved.decision,
            &flow,
            resolved.origin,
            resolved.source_nat_static,
            resolved.source_nat_validation_key.as_ref(),
            1_000_000_000,
            None,
        )
        .is_none(),
        "the first hit after activation refresh must not revoke"
    );
    assert!(
        sessions.entry_with_origin(&key).is_some(),
        "the imported row must not be deleted at its first hit"
    );
}

/// #16215: the OLD owner's shape. A locally-authored SNAT row is demoted
/// by DemoteOwnerRGS (origin flips to SyncImport) and its demote
/// re-resolution demotes the cluster-terminal FIB row to plain
/// DiscardRoute, so the stored row is terminal. Its first post-failover
/// hit on fw0 must NOT be judged on that stored terminal decision: the
/// hit re-resolves (the demoted row's retransmit resolves through the
/// same terminal FIB row, which the fabric rescue converts), and even
/// when the packet's own decision is the terminal DiscardRoute copy,
/// revalidation declines — the session survives on BOTH nodes, not only
/// the activating one. A FRESH decision that genuinely withdraws the
/// translation still revokes.
///
/// RED-on-revert: judging the stored terminal decision revokes here
/// (egress-0 miss); scoping the decline to the activating node revokes
/// the fw0 cell.
#[test]
fn demoted_local_snat_terminal_row_declines_on_old_owner_16215() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    let key = synced.key.clone();
    let metadata = synced.metadata.clone();
    let origin = synced.origin;
    let source_nat_static = synced.source_nat_static;
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    // The demoted stored row: terminal DiscardRoute, egress zeroed —
    // exactly what DemoteOwnerRGS + the HA demotion leave behind.
    let mut terminal = synced.decision.clone();
    terminal.resolution.disposition = ForwardingDisposition::DiscardRoute;
    terminal.resolution.egress_ifindex = 0;
    terminal.resolution.tx_ifindex = 0;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(
        SyncedSessionEntry {
            sibling_last_seen_ns: 0, last_served_ns: 0,
            decision: terminal,
            ..synced.clone()
}
        .into_session_install(1),
        false
    ));
    // First hit with the packet's own terminal decision (the retransmit
    // resolves through the same demoted row before any rescue): decline.
    assert!(
        source_nat_revocation_on_session_hit(
            &imported_snat_forwarding(false),
            &mut sessions,
            &key,
            &metadata,
            terminal,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_none(),
        "a demoted terminal row on the old owner must decline, not revoke (#16215)"
    );
    assert!(
        sessions.entry_with_origin(&key).is_some(),
        "the demoted row must survive its first hit on the old owner"
    );
    // First hit judged on a FRESH forwarding decision (the rescue /
    // re-resolution produced a real egress): judged, survives.
    let mut fresh = terminal;
    fresh.resolution.disposition = ForwardingDisposition::ForwardCandidate;
    fresh.resolution.egress_ifindex = 12;
    fresh.resolution.tx_ifindex = 12;
    assert!(
        source_nat_revocation_on_session_hit(
            &imported_snat_forwarding(false),
            &mut sessions,
            &key,
            &metadata,
            fresh,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_none(),
        "a fresh forwarding decision must judge and keep the live translation"
    );
    // A FRESH decision whose live configuration no longer holds the
    // translation revokes: withdraw the pool address and re-judge under
    // a new generation with the row carrying the fresh resolution (the
    // RefreshOwnerRGS rewrite shape).
    sessions.set_forwarding_revalidation_gen(2, 2);
    let (cur_decision, cur_metadata, _) = sessions
        .entry_with_origin(&key)
        .expect("row present before withdrawn rewrite");
    let mut real = cur_decision;
    real.resolution = fresh.resolution;
    assert!(sessions.refresh_for_ha_transition(&key, real, cur_metadata, 1_000_000));
    let mut withdrawn = imported_snat_forwarding(false);
    withdrawn.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "pool-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.99/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        }]);
    assert!(
        source_nat_revocation_on_session_hit(
            &withdrawn,
            &mut sessions,
            &key,
            &metadata,
            fresh,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_some(),
        "a fresh decision with a withdrawn translation must still revoke (#16215)"
    );
}

/// #16215 (third shape, FZDiag10): a peer-synced dynamic-SNAT row whose
/// STORED resolution is FabricRedirect (egress = fabric parent ifindex,
/// absent from `forwarding.egress`) must DECLINE on a forward hit — the
/// fabric leg's NAT validity is judged on the egress owner, not here.
/// Pre-fix the first validator check (`forwarding.egress.get(&4)` miss)
/// revoked unconditionally. A peer-synced row that gains a REAL egress
/// resolution still revokes when its SNAT rule is withdrawn.
///
/// #18531: the decline is keyed on the stored resolution, not the origin.
/// A locally-authored (`SharedPromote`) row with the same stored
/// FabricRedirect declines too: it is the split-RG failback shape, a
/// crash-takeover promotion hit after the RG1 demotion published and
/// before `DemoteOwnerRGS` retagged it.
///
/// RED-on-revert: removing the FabricRedirect decline revokes the first
/// cell (fabric-ifindex egress miss); re-gating it on `is_peer_synced()`
/// revokes the `SharedPromote` cell (#18531).
#[test]
fn peer_synced_fabric_redirect_snat_declines_16215() {
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    assert_eq!(
        synced.source_nat_static,
        Some(false),
        "fixture must be dynamic-SNAT provenance (live rows: Some(false))"
    );
    assert!(
        synced.origin.is_peer_synced(),
        "fixture origin must be peer-synced: {:?}",
        synced.origin
    );
    let key = synced.key.clone();
    let metadata = synced.metadata.clone();
    let origin = synced.origin;
    let source_nat_static = synced.source_nat_static;
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    // FabricRedirect stored resolution: egress = fabric parent ifindex 4,
    // which has NO EgressInterface row in imported_snat_forwarding (only
    // egress 12 exists) — the live egress-miss shape.
    let forwarding = imported_snat_forwarding(false);
    assert!(
        !forwarding.egress.contains_key(&4),
        "fixture: fabric ifindex 4 must be absent from the egress map"
    );
    let mut fabric_decision = synced.decision.clone();
    fabric_decision.resolution.disposition = ForwardingDisposition::FabricRedirect;
    fabric_decision.resolution.egress_ifindex = 4;
    fabric_decision.resolution.tx_ifindex = 4;

    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(
        SyncedSessionEntry {
            sibling_last_seen_ns: 0, last_served_ns: 0,
            decision: fabric_decision,
            ..synced.clone()
}
        .into_session_install(1),
        false
    ));
    // Forward hit with the packet decision also FabricRedirect (the live
    // subst=false shape): must decline, row survives.
    assert!(
        source_nat_revocation_on_session_hit(
            &forwarding,
            &mut sessions,
            &key,
            &metadata,
            fabric_decision,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_none(),
        "a peer-synced FabricRedirect stored row must decline, not revoke (#16215)"
    );
    assert!(
        sessions.entry_with_origin(&key).is_some(),
        "the peer-synced FabricRedirect row must survive its forward hit"
    );

    // #18531: the same stored FabricRedirect on a locally-authored row
    // (the crash-takeover `SharedPromote` on the LAN node at a split-RG
    // failback) names no local egress either, so it declines too.
    let mut local_sessions = SessionTable::new();
    local_sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(local_sessions.upsert_synced_with_origin(
        SyncedSessionEntry {
            sibling_last_seen_ns: 0, last_served_ns: 0,
            decision: fabric_decision,
            origin: SessionOrigin::SharedPromote,
            ..synced.clone()
        }
        .into_session_install(1),
        true
    ));
    let (_, _, local_origin) = local_sessions
        .entry_with_origin(&key)
        .expect("fixture: local FabricRedirect row installed");
    assert!(
        !local_origin.is_peer_synced(),
        "fixture: the row must be locally authored, got {local_origin:?}"
    );
    assert!(
        source_nat_revocation_on_session_hit(
            &forwarding,
            &mut local_sessions,
            &key,
            &metadata,
            fabric_decision,
            &flow,
            local_origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_none(),
        "a locally-authored FabricRedirect stored row must decline, not revoke (#18531)"
    );
    assert!(local_sessions.entry_with_origin(&key).is_some());

    // Withdrawn rule on a REAL-egress row still revokes: give the stored
    // row the real egress 12 resolution (the RefreshOwnerRGS rewrite
    // shape), withdraw the pool address, re-judge under a new generation.
    sessions.set_forwarding_revalidation_gen(2, 2);
    let (cur_decision, cur_metadata, _) = sessions
        .entry_with_origin(&key)
        .expect("row present before withdrawn rewrite");
    let mut real = cur_decision;
    real.resolution.disposition = ForwardingDisposition::ForwardCandidate;
    real.resolution.egress_ifindex = 12;
    real.resolution.tx_ifindex = 12;
    assert!(sessions.refresh_for_ha_transition(&key, real, cur_metadata, 1_000_000));
    let mut withdrawn = imported_snat_forwarding(false);
    withdrawn.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "pool-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.99/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        }]);
    assert!(
        source_nat_revocation_on_session_hit(
            &withdrawn,
            &mut sessions,
            &key,
            &metadata,
            real,
            &flow,
            origin,
            source_nat_static,
            None,
            1_000_000_000,
            None,
        )
        .is_some(),
        "a withdrawn SNAT rule on a real-egress row must still revoke (#16215)"
    );
}

/// FZDiag37/#16217: an established, traffic-carrying session must
/// NEVER be StaleSourceNat-revoked on a reverse hit whose forward
/// companion is not materialized locally (companion-less
/// fabric/synced reverse row): the row carries no forward VLAN
/// provenance by construction, so the missing-VLAN verdict is
/// structural absence, not staleness evidence — decline (keep
/// session, drop packet). The non-established twin keeps the
/// fail-closed revocation, and a genuinely withdrawn rule under a
/// NEW config epoch still revokes through the reverse hit.
///
/// GLM F2 correction: this first cell does NOT pin the (now
/// deleted) NoLocalEntry missing-VLAN guard — that guard was dead
/// (`forward_query` never has a local row in that arm). What this
/// cell pins is the companion-PRESENT decline (`forward_key` row
/// survives) judged through the main arm; the decisive
/// mutation-verified decline cell is
/// `companion_present_reverse_hit_declines_when_invalid_current_epoch_16217`
/// below. Companion-less shapes keep failing closed (controls).
#[test]
fn established_reverse_hit_never_stale_snat_revoked_16217() {
    let case = reverse_snat_case_13652();
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    // Forward row only (companion-less reverse hit): the imported row
    // imports Established (wire 0) and carries admitted traffic.
    assert!(sessions.install_with_protocol_with_origin(
        case.0.clone(),
        case.2,
        case.3.clone(),
        case.6,
        1_000_000,
        case.0.protocol,
        0x10,
    ));
    sessions.account_packet(&case.0, 100, 0x10, 0);
    sessions.account_packet(&case.1, 100, 0x10, 0);
    assert!(
        sessions.forward_established_with_traffic(&case.0),
        "fixture: forward row must be established with traffic"
    );
    sessions.mark_source_nat_revalidated(&case.0, Some(false));
    sessions.set_forwarding_revalidation_gen(2, 2);
    // Reverse hit with NO forward_ingress_vlan_id on the reverse row
    // (the companion-less fabric/synced shape): the missing-VLAN arm
    // would revoke; the established-guard must decline instead.
    let revocation = reverse_snat_hit_13652(&imported_snat_forwarding(false), &mut sessions, &case);
    assert!(
        revocation.is_none(),
        "an established session must decline, not revoke, on a companion-less reverse hit (FZDiag37)"
    );
    assert!(
        sessions.entry_with_origin(&case.0).is_some(),
        "the established forward row must survive its reverse hit"
    );

    // Control: the provenance-UNKNOWN shape (the #15958 legacy-peer
    // row: provenance None, nat_scope None, fabric, no forward VLAN)
    // keeps the fail-closed missing-VLAN revocation even when
    // established with traffic — unknown/legacy provenance carries no
    // positive dynamic-SNAT proof, so the #13910/#13771 fail-close
    // stands. (A Some(false) control would decline pre-guard via the
    // #15958 fabric arm and prove nothing about the guard.)
    let forwarding = reverse_snat_forwarding_13771(false);
    let mut unknown = reverse_snat_case_from_production_13771(&forwarding);
    unknown.5.forward_ingress_vlan_id = None;
    unknown.5.fabric_ingress = true;
    unknown.5.nat_scope_ifindex = None;
    unknown.7 = None;
    let mut sessions = SessionTable::new();
    // Companion-less: install ONLY the synthesized reverse row (the
    // forward half lives on another worker/node — the split shape).
    // The established forward state that must NOT rescue this
    // provenance-unknown row is counter traffic on the reverse row
    // itself is absent too: no forward row exists to be established.
    // The reverse companion row the hit lands on (companion-less =
    // no FORWARD row beside it on THIS worker — the production shape
    // installs only the synthesized reverse row here).
    assert!(sessions.install_with_protocol_with_origin(
        unknown.1.clone(),
        unknown.4,
        unknown.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        unknown.1.protocol,
        0x10,
    ));
    // No forward row locally: the guard cannot fire (nothing
    // established to protect), so the fail-close must stand.
    assert!(
        !sessions.forward_established_with_traffic(&unknown.0),
        "fixture: companion-less table holds no established forward row"
    );
    let revocation = reverse_snat_hit_fabric_15958(&forwarding, &mut sessions, &unknown)
        .expect("unknown-provenance fabric row must fail closed, not decline (FZDiag37 control)");
    assert!(revocation.canonical_key.is_none());
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// FZDiag37/#16217: the epoch escape — an established session whose
/// NAT binding ACTUALLY changed (rule withdrawn under a new config
/// generation) still revokes on a reverse hit; the guard declines
/// only while the judged epoch is current. And a declined-shape row
/// (provenance-less reverse row with a RECORDED forward VLAN) still
/// survives, exactly as the declined shapes did before.
#[test]
fn established_reverse_hit_revokes_on_config_epoch_change_16217() {
    let case = reverse_snat_case_13652();
    let mut no_rules = imported_snat_forwarding(false);
    no_rules.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    // Installed pair, established with traffic, judged at gen 1.
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.0.clone(),
        case.2,
        case.3.clone(),
        case.6,
        1_000_000,
        case.0.protocol,
        0x10,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    sessions.account_packet(&case.0, 100, 0x10, 0);
    sessions.account_packet(&case.1, 100, 0x10, 0);
    sessions.mark_source_nat_revalidated(&case.0, Some(false));
    // Same-epoch control: unchanged rule survives (judged valid).
    assert!(
        reverse_snat_hit_13652(&imported_snat_forwarding(false), &mut sessions, &case).is_none(),
        "an unchanged SNAT rule must survive the reverse hit"
    );
    // New config epoch + withdrawn rule: the established session's
    // binding actually changed, so the reverse hit revokes.
    sessions.set_forwarding_revalidation_gen(2, 2);
    let revocation = reverse_snat_hit_13652(&no_rules, &mut sessions, &case)
        .expect("a withdrawn SNAT rule under a new config epoch must revoke (#16217 epoch escape)");
    assert_eq!(revocation.canonical_key.as_ref(), Some(&case.0));
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
}

/// #16217 (GLM F2): the DECISIVE companion-present decline.
/// Forward + reverse rows BOTH installed locally, forward row
/// established with traffic, judged epoch CURRENT
/// (judged_epoch >= live_epoch), and the live verdict INVALID —
/// realized as a FIB-only invalidity: the stored decision egresses
/// an interface whose row was removed from the FIB egress map (the
/// validator's first check, `forwarding.egress.get(&egress)` miss,
/// with NO config rule change at all). The guard must DECLINE
/// (None) and the forward row must SURVIVE. Mutation-verified 2026-10-24:
/// neutering the main-arm guard condition to `false` turns this
/// cell red (and restoring it turns it green again).
/// And the imported-unjudged variant: a peer-imported row
/// (`source_nat_revalidated: None` at import) with the same
/// FIB-invalid stored egress must ALSO decline — the GLM F2
/// `unwrap_or(0)` hole made `judged(0) >= live` false and revoked
/// exactly these rows.
#[test]
fn companion_present_reverse_hit_declines_when_invalid_current_epoch_16217() {
    let case = reverse_snat_case_13652();
    // FIB-only invalidity: egress 999 is absent from the egress map.
    let mut bad_decision = case.2;
    bad_decision.resolution.egress_ifindex = 999;
    bad_decision.resolution.tx_ifindex = 999;
    let build = |judge: bool| {
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen(1, 1);
        assert!(sessions.install_with_protocol_with_origin(
            case.0.clone(),
            bad_decision,
            case.3.clone(),
            case.6,
            1_000_000,
            case.0.protocol,
            0x10,
        ));
        assert!(sessions.install_with_protocol_with_origin(
            case.1.clone(),
            case.4,
            case.5.clone(),
            SessionOrigin::ReverseFlow,
            1_000_000,
            case.1.protocol,
            0x10,
        ));
        sessions.account_packet(&case.0, 100, 0x10, 0);
        sessions.account_packet(&case.1, 100, 0x10, 0);
        assert!(
            sessions.forward_established_with_traffic(&case.0),
            "fixture: companion-present forward row must be established with traffic"
        );
        if judge {
            // Judged valid under epoch 1, live epoch still 1:
            // judged_epoch(1) >= live(1) => decline on invalid.
            sessions.mark_source_nat_revalidated(&case.0, Some(false));
        }
        sessions
    };
    // (a) judged-current + FIB-invalid => decline, row survives.
    let mut sessions = build(true);
    assert!(
        reverse_snat_hit_13652(&imported_snat_forwarding(false), &mut sessions, &case).is_none(),
        "companion-present established hit with current epoch must decline on FIB-only invalidity (GLM F2)"
    );
    assert!(
        sessions.entry_with_origin(&case.0).is_some(),
        "declined forward row must survive"
    );
    // (b) imported-unjudged (no judged epoch) + FIB-invalid => decline.
    // (`build(false)` installs locally and stamps the current gen, so
    // the unjudged shape is built via `upsert_synced` below, which
    // stamps `source_nat_revalidated: None` at import.)
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let synced = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    let mut synced_bad = synced.clone();
    synced_bad.decision.resolution.egress_ifindex = 999;
    synced_bad.decision.resolution.tx_ifindex = 999;
    assert!(sessions.upsert_synced_with_origin(synced_bad.into_session_install(1), false));
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    sessions.account_packet(&case.0, 100, 0x10, 0);
    sessions.account_packet(&case.1, 100, 0x10, 0);
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&case.0),
        None,
        "imported row must have no judged epoch (GLM F2 hole fixture)"
    );
    assert!(
        sessions.forward_established_with_traffic(&case.0),
        "imported row must be established with traffic"
    );
    assert!(
        reverse_snat_hit_13652(&imported_snat_forwarding(false), &mut sessions, &case).is_none(),
        "imported unjudged established row must decline on FIB-only invalidity (GLM F2)"
    );
    assert!(sessions.entry_with_origin(&case.0).is_some());
}

/// #16217 (run11): the production import shape behind the run11
/// recurrence. The serving node had aged the flow for 28s, so the HA
/// wire / shared row carries real counters (`fwd_packets`/
/// `rev_packets` > 0 on the `SyncedSessionEntry`), but
/// `into_session_install` used to DROP them and
/// `upsert_synced_with_origin` seeded `SessionCounters::default()`:
/// the imported forward row on the peer was established yet
/// traffic-less in its local table. In run11 exactly one data tuple
/// (stream 40384) was StaleSourceNat-revoked on fw0 at FO+1
/// (`snat_revoked` 0 -> 1, session gone at fo1, 53 permanent
/// per-stream zeros) while its sibling tuples survived — the race
/// is whether any local packet folded onto the row before the first
/// stale reverse hit judged it. This cell installs the forward row
/// ONLY through the production import path
/// (`build_synced_session_entry` -> `into_session_install` ->
/// `upsert_synced_with_origin`) with carried counters and NO local
/// `account_packet`, then drives the same FIB-invalid reverse hit
/// as the companion-present cell: the guard must decline and the
/// row must survive. Mutation: drop the counter seed in
/// `upsert_synced_with_origin` (or the fields in
/// `into_session_install`) and this cell goes red — the imported
/// row reads traffic-less, the guard does not fire, and the hit
/// revokes.
#[test]
fn imported_carried_counters_established_reverse_hit_declines_16217() {
    let case = reverse_snat_case_13652();
    let zones = rustc_hash::FxHashMap::from_iter([("lan".to_string(), 1), ("wan".to_string(), 2)]);
    let mut req = imported_snat_request(1, true);
    req.fwd_packets = 720_449;
    req.rev_packets = 61_823;
    let synced = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
        .expect("dynamic SNAT session imports from HA wire");
    assert_eq!(synced.fwd_packets, 720_449, "fixture: wire fwd count carried");
    assert_eq!(synced.rev_packets, 61_823, "fixture: wire rev count carried");
    let mut bad = synced;
    bad.decision.resolution.egress_ifindex = 999;
    bad.decision.resolution.tx_ifindex = 999;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(bad.into_session_install(1), false));
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    // No local account_packet: the ONLY traffic evidence is the
    // carried import counters.
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&case.0),
        None,
        "imported row must have no judged epoch"
    );
    assert!(
        sessions.forward_established_with_traffic(&case.0),
        "carried counters must make the imported row established-with-traffic without any local packet"
    );
    assert!(
        reverse_snat_hit_13652(&imported_snat_forwarding(false), &mut sessions, &case).is_none(),
        "imported established row with carried counters must decline on FIB-only invalidity (run11)"
    );
    assert!(
        sessions.entry_with_origin(&case.0).is_some(),
        "declined imported forward row must survive"
    );
    // Control: the same import with zero carried counters (legacy
    // peer / never-served row) keeps the fail-closed revocation —
    // the seed must not manufacture traffic evidence from nothing.
    let synced_zero = crate::server::helpers::build_synced_session_entry(
        &imported_snat_request(1, true),
        &zones,
        0,
    )
    .expect("dynamic SNAT session imports from HA wire");
    let mut bad_zero = synced_zero;
    bad_zero.decision.resolution.egress_ifindex = 999;
    bad_zero.decision.resolution.tx_ifindex = 999;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.upsert_synced_with_origin(bad_zero.into_session_install(1), false));
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    assert!(
        !sessions.forward_established_with_traffic(&case.0),
        "zero carried counters must stay traffic-less"
    );
    assert!(
        reverse_snat_hit_13652(&imported_snat_forwarding(false), &mut sessions, &case).is_some(),
        "traffic-less imported row must still fail closed on invalidity (control)"
    );
}

/// #16217 (GLM F1/F2): production-chain contract for a DECLINE /
/// canonical-less revocation outcome. The poll caller
/// (`poll_descriptor/mod.rs`, session-hit revocation block) treats
/// `Some(PolicyRevocation { canonical_key: None, .. })` as:
/// skip `delete_terminal_filtered_session` (session KEPT), then
/// recycle the descriptor (`scratch_recycle.push` + `continue`) —
/// the packet is DROPPED, never forwarded. This test pins the
/// revalidation-side half of that contract for every decline/
/// sessionless shape above: outcome is None (pure decline) or a
/// canonical-less revocation, the forward row (when present)
/// survives, and no canonical teardown key is ever produced for a
/// companion-less hit. The drop half is structural in the caller
/// (single `continue` after recycle, no TX enqueue on that path)
/// and is reviewed, not re-implemented, here.
#[test]
fn declined_reverse_hit_never_produces_teardown_key_16217() {
    let case = reverse_snat_case_13652();
    // Companion-less transient hit with withdrawn rules: sessionless
    // revocation, canonical None, nothing torn down.
    let mut no_rules = imported_snat_forwarding(false);
    no_rules.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    let revocation = reverse_snat_hit_13652(&no_rules, &mut sessions, &case)
        .expect("companion-less stale hit must produce the sessionless revocation");
    assert!(
        revocation.canonical_key.is_none(),
        "sessionless revocation must never carry a teardown key (caller keeps session, drops packet)"
    );
    assert_eq!(sessions.len(), 1, "no local row may be torn down");
}

/// #16217 (Final5, Codex): production-chain packet outcome for a
/// DECLINED reverse hit. Drives the exact production sequence the
/// poll caller (`poll_descriptor/mod.rs` session-hit block) runs:
/// 1. `source_nat_revocation_on_session_hit_with_ingress` on the
///    companion-present established FIB-invalid fixture returns
///    None (decline — see
///    `companion_present_reverse_hit_declines_when_invalid_current_epoch_16217`);
/// 2. decline (`None`) means the caller never builds a
///    `PolicyRevocation`, never calls
///    `delete_terminal_filtered_session`, and proceeds to forward
///    THIS packet through the ordinary session-hit serve — packet
///    outcome is "forwarded, session kept", NOT dropped. (Corrected
///    semantics: an SNAT-revalidation DECLINE differs from a
///    PolicyRevocation: decline = no opinion, packet served by the
///    session; revoke = teardown + drop. The revoked packet is the
///    dropped one; a declined packet must be served.)
/// 3. the canonical-less sessionless revocation shape, by
///    contrast, yields `Some(revocation{canonical_key: None})`:
///    the caller skips teardown (session kept) and recycles the
///    descriptor + continues — packet outcome "dropped, session
///    kept".
/// Both outcomes are asserted from the return values the caller
/// branches on, against the live session table (kept in both).
#[test]
fn declined_reverse_hit_packet_outcomes_16217() {
    // Decline arm: companion-present, established, FIB-invalid.
    let case = reverse_snat_case_13652();
    let mut bad_decision = case.2;
    bad_decision.resolution.egress_ifindex = 999;
    bad_decision.resolution.tx_ifindex = 999;
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions.install_with_protocol_with_origin(
        case.0.clone(),
        bad_decision,
        case.3.clone(),
        case.6,
        1_000_000,
        case.0.protocol,
        0x10,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    sessions.account_packet(&case.0, 100, 0x10, 0);
    sessions.account_packet(&case.1, 100, 0x10, 0);
    sessions.mark_source_nat_revalidated(&case.0, Some(false));
    let outcome = reverse_snat_hit_13652(&imported_snat_forwarding(false), &mut sessions, &case);
    assert!(
        outcome.is_none(),
        "decline: no revocation object => caller serves the packet (no teardown, no drop)"
    );
    assert!(
        sessions.entry_with_origin(&case.0).is_some()
            && sessions.entry_with_origin(&case.1).is_some(),
        "decline: both halves kept for the serve"
    );
    // Sessionless arm: ONLY the reverse row installed locally
    // (forward companion absent — the companion-less shape): a
    // withdrawn rule produces the canonical-less revocation; the
    // caller skips teardown (nothing claimed) and recycles the
    // descriptor — packet dropped, reverse row kept.
    let mut no_rules = imported_snat_forwarding(false);
    no_rules.source_nat_rules = crate::nat::parse_source_nat_rules(&[]);
    let mut sessions2 = SessionTable::new();
    sessions2.set_forwarding_revalidation_gen(1, 1);
    assert!(sessions2.install_with_protocol_with_origin(
        case.1.clone(),
        case.4,
        case.5.clone(),
        SessionOrigin::ReverseFlow,
        1_000_000,
        case.1.protocol,
        0x10,
    ));
    let revocation = reverse_snat_hit_13652(&no_rules, &mut sessions2, &case)
        .expect("withdrawn rule must produce the sessionless revocation");
    assert!(
        revocation.canonical_key.is_none(),
        "sessionless: caller skips teardown (kept) and drops only this packet"
    );
    assert!(sessions2.entry_with_origin(&case.1).is_some(), "sessionless: local reverse row kept");
}

// ---------------------------------------------------------------------------
// #16826: an HA-imported session on a tagged RETH unit (reth0.80) whose
// NAT scope was folded to the PARENT is revalidated against the parent's
// interface/RI scope and revoked; with the logical scope it survives.
// ---------------------------------------------------------------------------

fn imported_reth_vlan_forwarding_16826() -> ForwardingState {
    // Parent 20 (no own zone/config scope for the rule), logical 22 = reth0.80.
    let mut forwarding = imported_snat_forwarding(false);
    forwarding.ifindex_to_config_name.insert(20, "ge-7/0/2".to_string());
    forwarding.ifindex_to_config_name.insert(22, "reth0.80".to_string());
    forwarding.ifindex_to_zone_id.insert(22, 1);
    forwarding.ifindex_unambiguous_zone_id.insert(12, 2);
    forwarding.ingress_logical_ifindex.insert((20, 80), 22);
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::protocol::SourceNATRuleSnapshot {
            name: "reth80-pool".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            from_interface: "reth0.80".to_string(),
            source_addresses: vec!["10.0.0.1/32".to_string()],
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 45_000,
            port_high: 45_000,
            ..Default::default()
        }]);
    forwarding
}

fn imported_reth_vlan_hit_16826(nat_scope_ifindex: Option<i32>) -> Option<PolicyRevocation> {
    let forwarding = imported_reth_vlan_forwarding_16826();
    let (_f, decision, mut metadata, key) =
        snat_vlan_trunk_case_12861(forwarding.clone(), 20, 80, false);
    metadata.nat_scope_ifindex = nat_scope_ifindex;
    scoped_snat_hit_15176(&forwarding, decision, &metadata, &key)
}

#[test]
fn imported_reth_vlan_logical_scope_survives_16826() {
    assert!(
        imported_reth_vlan_hit_16826(Some(22)).is_none(),
        "imported reth0.80 session with logical scope 22 must survive its first hit"
    );
}

#[test]
fn imported_reth_vlan_parent_scope_revokes_16826() {
    // Anti-mutant / defect shape: the parent scope the pre-#16826 fold shipped.
    let revocation = imported_reth_vlan_hit_16826(Some(20))
        .expect("parent-scoped reth0.80 session must revoke (the #16826 defect)");
    assert!(matches!(revocation.reason, PolicyRevocationReason::StaleSourceNat));
}

#[test]
fn imported_reth_vlan_scopeless_kept_16826() {
    // Control unchanged: no recorded scope keeps (#15176 discipline). The
    // imported row carries a real ingress identity (20,80), so the keep
    // arm requires the scope-less decline to hold for it.
    let (decision, metadata, key) = {
        let forwarding = imported_reth_vlan_forwarding_16826();
        let (_f, d, mut m, k) = snat_vlan_trunk_case_12861(forwarding, 20, 80, false);
        m.nat_scope_ifindex = None;
        (d, m, k)
    };
    let forwarding = imported_reth_vlan_forwarding_16826();
    // Identity present + no scope: revalidation derives (20,80)->22, so it
    // also survives — either path must not revoke.
    assert!(scoped_snat_hit_15176(&forwarding, decision, &metadata, &key).is_none());
}

/// The predicate, row by row: each of its four conditions is load-bearing,
/// and every row it must leave judged stays judged.
#[test]
fn non_owner_gateway_fallback_predicate_table_18691() {
    use crate::afxdp::tests_split_rg_failback_18531::{
        exported_forward, owner_ha, rg, rg_taking_node_forwarding, split_ha, Family,
        FABRIC_IFINDEX, LAN_HOST, WAN_UNIT_IFINDEX,
    };
    use super::judged_line_is_non_owner_gateway_fallback as p;
    // reth0.50 in the captured split snapshot: the WAN gateway VLAN.
    const WAN_GATEWAY_UNIT_IFINDEX: i32 = 13;
    let forwarding = rg_taking_node_forwarding();
    let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
    let split = split_ha(now_secs);
    let owner = owner_ha(now_secs);
    // RG1 (WAN) forwarding here, RG2 (LAN) the peer's.
    let wan_owner = BTreeMap::from([
        (0, rg(true, now_secs)),
        (1, rg(true, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    // No RG forwarding here at all: RG0 inactive too, so an RG-less egress
    // cannot be masked by `ha_state.get(&0)` answering "active".
    let none_active = BTreeMap::from([
        (0, rg(false, now_secs)),
        (1, rg(false, now_secs)),
        (2, rg(false, now_secs)),
    ]);
    let wan_key = exported_forward(&forwarding, Family::V4).key;
    let mut internet_key = wan_key.clone();
    internet_key.dst_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    // A WAN-side line toward a LAN destination (RG2's connected prefix).
    let mut lan_dst_key = wan_key.clone();
    lan_dst_key.dst_ip = IpAddr::V4(LAN_HOST);
    let line = |disposition, egress_ifindex| SessionDecision {
        resolution: ForwardingResolution {
            disposition,
            egress_ifindex,
            ..exported_forward(&forwarding, Family::V4).decision.resolution
        },
        ..exported_forward(&forwarding, Family::V4).decision
    };
    // DNAT to the peer-owned WAN host from a gateway-routed original
    // destination: the post-translation destination decides.
    let mut dnat_line = line(ForwardingDisposition::ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX);
    dnat_line.nat.rewrite_dst = Some(wan_key.dst_ip);
    use ForwardingDisposition::*;
    let rows: [(&str, Option<&BTreeMap<i32, HAGroupRuntime>>, &crate::session::SessionKey, SessionDecision, bool); 14] = [
        ("live: FC on the gateway VLAN, RG1 the peer's", Some(&split), &wan_key, line(ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX), true),
        ("live: MissingNeighbor on the gateway VLAN", Some(&split), &wan_key, line(MissingNeighbor, WAN_GATEWAY_UNIT_IFINDEX), true),
        ("owner: RG1 forwarding here", Some(&owner), &wan_key, line(ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX), false),
        ("the destination's connected egress", Some(&split), &wan_key, line(ForwardCandidate, WAN_UNIT_IFINDEX), false),
        ("gateway-routed destination (Unknown owner)", Some(&split), &internet_key, line(ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX), false),
        ("fabric egress", Some(&split), &wan_key, line(ForwardCandidate, FABRIC_IFINDEX), false),
        ("HAInactive is the existing decline's", Some(&split), &wan_key, line(HAInactive, WAN_GATEWAY_UNIT_IFINDEX), false),
        ("LocalDelivery is not a forwarding line", Some(&split), &wan_key, line(LocalDelivery, WAN_GATEWAY_UNIT_IFINDEX), false),
        ("no HA view (standalone)", None, &wan_key, line(ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX), false),
        ("egress RG forwarding here, destination owner the peer's", Some(&wan_owner), &lan_dst_key, line(ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX), false),
        ("destination owner forwarding here (LAN destination on the LAN owner)", Some(&split), &lan_dst_key, line(ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX), false),
        ("no egress", Some(&split), &wan_key, line(ForwardCandidate, 0), false),
        ("no egress, no RG forwarding here", Some(&none_active), &wan_key, line(ForwardCandidate, 0), false),
        ("DNAT: the post-translation destination decides", Some(&split), &internet_key, dnat_line, true),
    ];
    for (name, ha, key, judged, want) in rows {
        assert_eq!(p(&forwarding, ha.map(|h| (h, now_secs)), key, &judged), want, "{name}");
    }
}
