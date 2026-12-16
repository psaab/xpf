// #18530: synced-promotion and cross-worker Completed-relay conntrack mirror
// timeout refresh regression tests.

use super::*;
use crate::session::{HandshakeRelay, HandshakeRelayStage, SessionInstall, TcpHandshakeState};

fn key_18530(src_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn decision_18530() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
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

fn metadata_18530(is_reverse: bool) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: if is_reverse { 2 } else { 1 },
        egress_zone: if is_reverse { 1 } else { 2 },
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: if is_reverse { 12 } else { 24 },
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 1,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    }
}

fn forwarding_18530() -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.zone_name_to_id.insert("lan".to_string(), 1);
    forwarding.zone_name_to_id.insert("wan".to_string(), 2);
    forwarding.zone_set_validated = true;
    forwarding
}

/// #18530: `promote_synced_session_with_conntrack` completing a peer-synced
/// `HandshakePending` replica must immediately refresh the forward conntrack
/// mirror row's timeout from opening (20s) to established (1800s).
///
/// RED on revert: removing the `restamp_bpf_conntrack_timeout` call in
/// `promote.rs` clears `cluster_synced` but leaves `timeout_secs` at 20s.
#[test]
fn synced_promotion_handshake_completion_refreshes_conntrack_timeout_18530() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();

    let opening_secs =
        (crate::session::SessionTimeouts::default().tcp_opening_ns / 1_000_000_000) as u32;
    let established_secs =
        (crate::session::SessionTimeouts::default().tcp_established_ns / 1_000_000_000) as u32;
    assert_eq!(opening_secs, 20);
    assert_eq!(established_secs, 1800);

    let key = key_18530(41854);
    let decision = decision_18530();
    let metadata = metadata_18530(false);
    let forwarding = forwarding_18530();

    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &key,
            decision,
            &metadata,
            0,
            0,
            185301,
            opening_secs,
            SessionOrigin::SyncImport,
            crate::afxdp::bpf_map::SESS_STATE_SYN_RECV,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written,
        "premise: seeded peer-synced conntrack row at opening timeout"
    );
    let seeded_row = crate::afxdp::bpf_map::conntrack_row_for_test(&key)
        .expect("premise: forward conntrack mirror row exists");
    assert!(seeded_row.cluster_synced, "premise: row starts cluster-synced");
    assert_eq!(
        seeded_row.timeout_secs, opening_secs,
        "premise: row starts at opening timeout (20s)"
    );

    let mut sessions = SessionTable::new();
    assert!(
        sessions.upsert_synced_with_origin(
            SessionInstall {
                key: key.clone(),
                decision,
                metadata: metadata.clone(),
                origin: SessionOrigin::SyncImport,
                now_ns: 1_000_000,
                protocol: PROTO_TCP,
                tcp_flags: 0x10,
                generation: 0,
                session_id: 185301,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::HandshakePending.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 1,
                source_nat_static: None,
            },
            true,
        ),
        "premise: installed peer-synced HandshakePending replica"
    );
    assert_eq!(
        sessions.handshake_state_wire_for(&key),
        TcpHandshakeState::HandshakePending.to_wire(),
        "premise: replica is HandshakePending before promotion"
    );
    assert_eq!(
        sessions.timeout_secs_for(&key),
        opening_secs,
        "premise: replica starts on opening timeout"
    );
    let _ = sessions.drain_deltas(16);

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    if let Some(entry) = sessions.synced_entry_for(&key) {
        shared_sessions.lock().unwrap().insert(key.clone(), entry);
    }
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_worker_commands = vec![peer_queue];
    let shared = SharedSessionRefs {
        sessions: &shared_sessions,
        nat_sessions: &shared_nat_sessions,
        forward_wire_sessions: &shared_forward_wire_sessions,
        owner_rg_indexes: &shared_owner_rg_indexes,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: empty_worker_commands_by_id(),
        conntrack: ConntrackFds {
            v4: crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            v6: -1,
        },
        tick: Tick::from_parts(2_000_000, 2),
    };
    let mut resolved = ResolvedFlowSessionDecision {
        key: key.clone(),
        session_id: 185301,
        timeout_secs: opening_secs,
        decision,
        source_nat_static: None,
        metadata: metadata.clone(),
        origin: SessionOrigin::SyncImport,
        source_nat_validation_key: None,
        created: false,
        install_failed: false,
        authority_deferred: true,
        deferred_forwarding_revalidation: None,
        deferred_synced_promotion: Some(DeferredSyncedPromotion {
            key: key.clone(),
            decision,
            metadata: metadata.clone(),
            origin: SessionOrigin::SyncImport,
            fabric_ingress: false,
            protocol: PROTO_TCP,
            tcp_flags: crate::tcp_flags::TCP_ACK,
            now_ns: 2_000_000,
            ack: None,
        }),
        deferred_shared_materialization: None,
        deferred_synced_purge: None,
        fabric_adopted: false,
        demotion_window_stored_pair_only: false,
        materialize_divergence: crate::afxdp::session_glue::MaterializeDivergence::None,
        promotion_deferred: false,
    };

    let publishes_before = crate::afxdp::bpf_map::conntrack_publishes().len();
    let mut evicted_keys = Vec::new();
    let ha_state = std::collections::BTreeMap::new();
    maybe_promote_synced_session_with_conntrack(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        shared,
        &forwarding,
        &ha_state,
        crate::tcp_flags::TCP_ACK,
        0,
        SessionHitVerdict::Owner,
        &mut resolved,
        &mut evicted_keys,
    );

    assert_eq!(
        sessions.handshake_state_wire_for(&key),
        TcpHandshakeState::Established.to_wire(),
        "premise: synced promotion completed the pending TCP handshake"
    );
    assert_eq!(
        sessions.timeout_secs_for(&key),
        established_secs,
        "premise: local session table moved to established timeout"
    );

    let refreshed_row = crate::afxdp::bpf_map::conntrack_row_for_test(&key)
        .expect("conntrack mirror row remains present after promotion");
    let mut expected_row = seeded_row;
    expected_row.cluster_synced = false;
    expected_row.timeout_secs = established_secs;
    expected_row.state = crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED;
    assert_eq!(
        refreshed_row, expected_row,
        "#18530: synced promotion handshake completion must clear cluster_synced and refresh conntrack mirror timeout to 1800s"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_publishes().len(),
        publishes_before,
        "#18530: synced promotion timeout refresh must use RMW, not republish"
    );
}

/// #18530: cross-worker `WorkerCommand::HandshakeRelay` with
/// `HandshakeRelayStage::Completed` must refresh the forward conntrack mirror
/// row's timeout when `apply_handshake_relay` advances the table to
/// Established (and leave it untouched for rejected/non-Completed relays).
///
/// RED on revert: removing the `restamp_bpf_conntrack_timeout` call in
/// `worker_command_dispatch.rs` leaves the conntrack mirror row's
/// `timeout_secs` stuck at 20s after `Completed` relay dispatch.
#[test]
fn cross_worker_completed_handshake_relay_refreshes_conntrack_timeout_18530() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();

    let opening_secs =
        (crate::session::SessionTimeouts::default().tcp_opening_ns / 1_000_000_000) as u32;
    let established_secs =
        (crate::session::SessionTimeouts::default().tcp_established_ns / 1_000_000_000) as u32;
    assert_eq!(opening_secs, 20);
    assert_eq!(established_secs, 1800);

    let forward = key_18530(41855);
    let decision = decision_18530();
    let reverse = crate::session::reverse_session_key(&forward, decision.nat);
    let fwd_meta = metadata_18530(false);
    let rev_meta = metadata_18530(true);
    let forwarding = forwarding_18530();

    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin(
        forward.clone(),
        decision,
        fwd_meta.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000,
        PROTO_TCP,
        TCP_FLAG_SYN,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        reverse.clone(),
        decision,
        rev_meta,
        SessionOrigin::ReverseFlow,
        1_000_000,
        PROTO_TCP,
        TCP_FLAG_SYN,
    ));
    // Advance pair to HandshakePending via reverse SYN-ACK.
    assert!(sessions
        .lookup_with_origin(&reverse, 2_000_000, TCP_FLAG_SYN | crate::tcp_flags::TCP_ACK)
        .is_some());
    assert_eq!(
        sessions.handshake_state_wire_for(&forward),
        TcpHandshakeState::HandshakePending.to_wire(),
        "premise: pair is HandshakePending before Completed relay"
    );
    assert_eq!(
        sessions.timeout_secs_for(&forward),
        opening_secs,
        "premise: pair starts on opening timeout"
    );
    let session_id = sessions.session_id_for(&forward);
    assert_ne!(session_id, 0, "premise: forward entry has a nonzero session_id");

    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &forward,
            decision,
            &fwd_meta,
            0,
            0,
            session_id,
            opening_secs,
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_SYN_RECV,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written,
        "premise: forward conntrack mirror row seeded at opening timeout"
    );
    let opening_row = crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
        .expect("premise: forward conntrack mirror row exists");
    assert_eq!(opening_row.timeout_secs, opening_secs);

    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut cancelled_keys = Vec::new();
    let mut cancelled_keys_seen = FastSet::default();
    let mut exported_sequences = Vec::new();
    let mut export_window_sequences = Vec::new();
    let mut export_owner_rgs = Vec::new();
    let mut export_kick_epoch = None;
    let mut stale_replay_dropped_keys = Vec::new();
    let mut deleted_synced_keys = Vec::new();
    let mut deleted_pptp_control_channels = Vec::new();
    let mut shaped_tx_requests = Vec::new();
    let mut vacate_all_shared_exact_slots = false;

    let publishes_before = crate::afxdp::bpf_map::conntrack_publishes().len();
    let mut scratch = VecDeque::new();
    // Negative controls: mismatched session_id Completed relay and Promoted
    // relay on an already-pending pair must both be no-ops on the mirror row.
    scratch.push_back(WorkerCommand::HandshakeRelay(HandshakeRelay {
        forward_key: forward.clone(),
        reverse_key: reverse.clone(),
        session_id: session_id.wrapping_add(1),
        stage: HandshakeRelayStage::Completed,
        target_worker: None,
        synack_ack: None,
        server_ack_end: None,
        close_bits: 0,
        emit_ha_update: false,
    }));
    scratch.push_back(WorkerCommand::HandshakeRelay(HandshakeRelay {
        forward_key: forward.clone(),
        reverse_key: reverse.clone(),
        session_id,
        stage: HandshakeRelayStage::Promoted,
        target_worker: None,
        synack_ack: None,
        server_ack_end: None,
        close_bits: 0,
        emit_ha_update: false,
    }));
    {
        let mut refresh_sweep = RefreshOwnerRgsSweep::default();
        let mut ctx = commands::WorkerCommandDispatchContext {
            sessions: &mut sessions,
            session_map: SteeringMap::unshared_for_test(-1),
            conntrack_v4_fd: crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            conntrack_v6_fd: -1,
            forwarding: &forwarding,
            ha_state: &ha_state,
            dynamic_neighbors: &dynamic_neighbors,
            shared_sessions: None,
            worker_id: 0,
            now_ns: 3_000_000,
            now_secs: 3,
            cancelled_keys: &mut cancelled_keys,
            cancelled_keys_seen: &mut cancelled_keys_seen,
            exported_sequences: &mut exported_sequences,
            export_window_sequences: &mut export_window_sequences,
            export_owner_rgs: &mut export_owner_rgs,
            export_kick_epoch: &mut export_kick_epoch,
            stale_replay_dropped_keys: &mut stale_replay_dropped_keys,
            deleted_synced_keys: &mut deleted_synced_keys,
            upserted_synced_keys: &mut Vec::new(),
            handshake_relay_close_publications: &mut Vec::new(),
            deleted_pptp_control_channels: &mut deleted_pptp_control_channels,
            shaped_tx_requests: &mut shaped_tx_requests,
            vacate_all_shared_exact_slots: &mut vacate_all_shared_exact_slots,
            refresh_sweep: &mut refresh_sweep,
        };
        commands::dispatch_worker_commands(&mut ctx, &mut scratch);
    }
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
            .expect("row still present after no-op relays")
            .timeout_secs,
        opening_secs,
        "negative control: rejected/non-Completed relays must not alter conntrack timeout"
    );

    // Positive leg: matching Completed relay advances to Established and
    // refreshes the forward conntrack mirror timeout to 1800s.
    scratch.push_back(WorkerCommand::HandshakeRelay(HandshakeRelay {
        forward_key: forward.clone(),
        reverse_key: reverse.clone(),
        session_id,
        stage: HandshakeRelayStage::Completed,
        target_worker: None,
        synack_ack: None,
        server_ack_end: None,
        close_bits: 0,
        emit_ha_update: false,
    }));
    {
        let mut refresh_sweep = RefreshOwnerRgsSweep::default();
        let mut ctx = commands::WorkerCommandDispatchContext {
            sessions: &mut sessions,
            session_map: SteeringMap::unshared_for_test(-1),
            conntrack_v4_fd: crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            conntrack_v6_fd: -1,
            forwarding: &forwarding,
            ha_state: &ha_state,
            dynamic_neighbors: &dynamic_neighbors,
            shared_sessions: None,
            worker_id: 0,
            now_ns: 4_000_000,
            now_secs: 4,
            cancelled_keys: &mut cancelled_keys,
            cancelled_keys_seen: &mut cancelled_keys_seen,
            exported_sequences: &mut exported_sequences,
            export_window_sequences: &mut export_window_sequences,
            export_owner_rgs: &mut export_owner_rgs,
            export_kick_epoch: &mut export_kick_epoch,
            stale_replay_dropped_keys: &mut stale_replay_dropped_keys,
            deleted_synced_keys: &mut deleted_synced_keys,
            upserted_synced_keys: &mut Vec::new(),
            handshake_relay_close_publications: &mut Vec::new(),
            deleted_pptp_control_channels: &mut deleted_pptp_control_channels,
            shaped_tx_requests: &mut shaped_tx_requests,
            vacate_all_shared_exact_slots: &mut vacate_all_shared_exact_slots,
            refresh_sweep: &mut refresh_sweep,
        };
        commands::dispatch_worker_commands(&mut ctx, &mut scratch);
    }

    assert_eq!(
        sessions.handshake_state_wire_for(&forward),
        TcpHandshakeState::Established.to_wire(),
        "premise: Completed relay moved the pair to Established"
    );
    assert_eq!(
        sessions.timeout_secs_for(&forward),
        established_secs,
        "premise: worker session table moved to established timeout"
    );

    let refreshed_row = crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
        .expect("conntrack mirror row remains present after Completed relay");
    let mut expected_row = opening_row;
    expected_row.timeout_secs = established_secs;
    expected_row.state = crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED;
    assert_eq!(
        refreshed_row, expected_row,
        "#18530: Completed HandshakeRelay dispatch must refresh only the forward conntrack mirror timeout to 1800s"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_publishes().len(),
        publishes_before,
        "#18530: Completed relay timeout refresh must use RMW, not republish"
    );
}

/// #19302: cross-worker `WorkerCommand::HandshakeRelay` with
/// `HandshakeRelayStage::NonTcpPromoted` must refresh the forward conntrack
/// mirror row's timeout to the promoted application inactivity timeout and
/// advance its state from `SESS_STATE_NEW` to `SESS_STATE_ESTABLISHED` via RMW.
///
/// RED on revert: removing the `NonTcpPromoted` arm in
/// `worker_command_dispatch.rs` leaves the conntrack mirror row stuck at
/// `60s / SESS_STATE_NEW`.
#[test]
fn cross_worker_non_tcp_promoted_handshake_relay_refreshes_conntrack_19302() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();

    const GLOBAL_UDP_SECS: u32 = 60;
    const APP_TIMEOUT_SECS: u32 = 3_600;
    const APP_TIMEOUT_NS: u64 = (APP_TIMEOUT_SECS as u64) * 1_000_000_000;

    let mut forward = key_18530(49_302);
    forward.protocol = crate::ip_proto::PROTO_UDP;
    let decision = decision_18530();
    let reverse = crate::session::reverse_session_key(&forward, decision.nat);
    let mut fwd_meta = metadata_18530(false);
    fwd_meta.inactivity_timeout_ns = Some(APP_TIMEOUT_NS);
    let mut rev_meta = metadata_18530(true);
    rev_meta.inactivity_timeout_ns = Some(APP_TIMEOUT_NS);
    let forwarding = forwarding_18530();

    let mut sessions = SessionTable::new();
    sessions.set_session_id_namespace(0, 1);
    assert!(sessions.install_with_protocol_with_origin(
        forward.clone(),
        decision,
        fwd_meta.clone(),
        SessionOrigin::ForwardFlow,
        1_000_000,
        crate::ip_proto::PROTO_UDP,
        0,
    ));
    let session_id = sessions.session_id_for(&forward);
    assert_ne!(session_id, 0);
    assert!(
        sessions.install_with_protocol_with_origin_and_source_nat_with_session_id(
            reverse.clone(),
            decision,
            rev_meta,
            SessionOrigin::ReverseFlow,
            1_000_000,
            crate::ip_proto::PROTO_UDP,
            0,
            None,
            session_id,
        )
    );
    assert_eq!(sessions.timeout_secs_for(&forward), GLOBAL_UDP_SECS);
    assert_eq!(
        sessions.conntrack_state_for(&forward),
        crate::afxdp::bpf_map::SESS_STATE_NEW
    );

    assert_eq!(
        crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            -1,
            &forward,
            decision,
            &fwd_meta,
            0,
            0,
            session_id,
            GLOBAL_UDP_SECS,
            SessionOrigin::ForwardFlow,
            crate::afxdp::bpf_map::SESS_STATE_NEW,
        ),
        crate::afxdp::bpf_map::ConntrackPublishResult::Written,
        "premise: forward UDP conntrack mirror row seeded at global 60s / NEW"
    );
    let initial_row = crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
        .expect("premise: forward conntrack mirror row exists");
    assert_eq!(initial_row.timeout_secs, GLOBAL_UDP_SECS);
    assert_eq!(initial_row.state, crate::afxdp::bpf_map::SESS_STATE_NEW);

    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut cancelled_keys = Vec::new();
    let mut cancelled_keys_seen = FastSet::default();
    let mut exported_sequences = Vec::new();
    let mut export_window_sequences = Vec::new();
    let mut export_owner_rgs = Vec::new();
    let mut export_kick_epoch = None;
    let mut stale_replay_dropped_keys = Vec::new();
    let mut deleted_synced_keys = Vec::new();
    let mut deleted_pptp_control_channels = Vec::new();
    let mut shaped_tx_requests = Vec::new();
    let mut vacate_all_shared_exact_slots = false;

    let publishes_before = crate::afxdp::bpf_map::conntrack_publishes().len();
    let mut scratch = VecDeque::new();
    // Negative control: wrong session_id must leave mirror row untouched.
    scratch.push_back(WorkerCommand::HandshakeRelay(HandshakeRelay {
        forward_key: forward.clone(),
        reverse_key: reverse.clone(),
        session_id: session_id.wrapping_add(1),
        stage: HandshakeRelayStage::NonTcpPromoted,
        target_worker: None,
        synack_ack: None,
        server_ack_end: None,
        close_bits: 0,
        emit_ha_update: false,
    }));
    {
        let mut refresh_sweep = RefreshOwnerRgsSweep::default();
        let mut ctx = commands::WorkerCommandDispatchContext {
            sessions: &mut sessions,
            session_map: SteeringMap::unshared_for_test(-1),
            conntrack_v4_fd: crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            conntrack_v6_fd: -1,
            forwarding: &forwarding,
            ha_state: &ha_state,
            dynamic_neighbors: &dynamic_neighbors,
            shared_sessions: None,
            worker_id: 1,
            now_ns: 2_000_000,
            now_secs: 2,
            cancelled_keys: &mut cancelled_keys,
            cancelled_keys_seen: &mut cancelled_keys_seen,
            exported_sequences: &mut exported_sequences,
            export_window_sequences: &mut export_window_sequences,
            export_owner_rgs: &mut export_owner_rgs,
            export_kick_epoch: &mut export_kick_epoch,
            stale_replay_dropped_keys: &mut stale_replay_dropped_keys,
            deleted_synced_keys: &mut deleted_synced_keys,
            upserted_synced_keys: &mut Vec::new(),
            handshake_relay_close_publications: &mut Vec::new(),
            deleted_pptp_control_channels: &mut deleted_pptp_control_channels,
            shaped_tx_requests: &mut shaped_tx_requests,
            vacate_all_shared_exact_slots: &mut vacate_all_shared_exact_slots,
            refresh_sweep: &mut refresh_sweep,
        };
        commands::dispatch_worker_commands(&mut ctx, &mut scratch);
    }
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
            .expect("row still present after wrong-id relay"),
        initial_row,
        "#19302 negative control: rejected NonTcpPromoted relay must not alter conntrack row"
    );

    // Positive leg: matching NonTcpPromoted relay advances mirror row to 3600s / ESTABLISHED.
    scratch.push_back(WorkerCommand::HandshakeRelay(HandshakeRelay {
        forward_key: forward.clone(),
        reverse_key: reverse.clone(),
        session_id,
        stage: HandshakeRelayStage::NonTcpPromoted,
        target_worker: None,
        synack_ack: None,
        server_ack_end: None,
        close_bits: 0,
        emit_ha_update: false,
    }));
    {
        let mut refresh_sweep = RefreshOwnerRgsSweep::default();
        let mut ctx = commands::WorkerCommandDispatchContext {
            sessions: &mut sessions,
            session_map: SteeringMap::unshared_for_test(-1),
            conntrack_v4_fd: crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            conntrack_v6_fd: -1,
            forwarding: &forwarding,
            ha_state: &ha_state,
            dynamic_neighbors: &dynamic_neighbors,
            shared_sessions: None,
            worker_id: 1,
            now_ns: 3_000_000,
            now_secs: 3,
            cancelled_keys: &mut cancelled_keys,
            cancelled_keys_seen: &mut cancelled_keys_seen,
            exported_sequences: &mut exported_sequences,
            export_window_sequences: &mut export_window_sequences,
            export_owner_rgs: &mut export_owner_rgs,
            export_kick_epoch: &mut export_kick_epoch,
            stale_replay_dropped_keys: &mut stale_replay_dropped_keys,
            deleted_synced_keys: &mut deleted_synced_keys,
            upserted_synced_keys: &mut Vec::new(),
            handshake_relay_close_publications: &mut Vec::new(),
            deleted_pptp_control_channels: &mut deleted_pptp_control_channels,
            shaped_tx_requests: &mut shaped_tx_requests,
            vacate_all_shared_exact_slots: &mut vacate_all_shared_exact_slots,
            refresh_sweep: &mut refresh_sweep,
        };
        commands::dispatch_worker_commands(&mut ctx, &mut scratch);
    }

    assert_eq!(sessions.timeout_secs_for(&forward), APP_TIMEOUT_SECS);
    assert_eq!(
        sessions.conntrack_state_for(&forward),
        crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED
    );
    let refreshed_row = crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
        .expect("conntrack mirror row remains present after NonTcpPromoted relay");
    let mut expected_row = initial_row;
    expected_row.timeout_secs = APP_TIMEOUT_SECS;
    expected_row.state = crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED;
    assert_eq!(
        refreshed_row, expected_row,
        "#19302: NonTcpPromoted HandshakeRelay dispatch must refresh conntrack mirror timeout to 3600s and state to ESTABLISHED"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_publishes().len(),
        publishes_before,
        "#19302: NonTcpPromoted relay conntrack refresh must use RMW, not republish"
    );
}
