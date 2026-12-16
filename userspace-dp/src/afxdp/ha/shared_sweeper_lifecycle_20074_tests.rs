//! Regression tests for shared-session lifecycle, timeouts, RT_FLOW volume,
//! sweeper backlog continuation, and failed-Close resync latching:
//! `#19992`, `#20074`, `#20293`, `#20294`, `#20092`, `#20305`.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD;
use crate::afxdp::coordinator::{Coordinator, WorkerRuntimeRecord};
use crate::afxdp::ha::{
    MAX_DEFERRED_SWEEPER_CLOSES, SHARED_SWEEP_BACKLOG_INTERVAL, SHARED_SWEEP_INTERVAL,
    SHARED_SWEEP_MAX_SLICE_BUDGET, SHARED_SWEEP_REAP_BUDGET, SharedSweepReport,
    sweep_shared_sessions_slice, sweeper_next_wait_interval, sweeper_slice_budget,
};
use crate::afxdp::shared_ops::{
    publish_shared_session, restamp_shared_forward_wire_established,
    restamp_shared_handshakes_established,
};
use crate::afxdp::testfx::{test_forwarding_state_split_rgs, test_key, test_metadata};
use crate::afxdp::types::ForwardingState;
use crate::afxdp::worker::SyncedSessionEntry;
use crate::afxdp::{
    ForwardingDisposition, PROTO_GRE, PROTO_ICMP, PROTO_TCP, PROTO_UDP, SyncedImportOutcome,
};
use crate::event_stream::DataplaneEventRateLimitConfig;
use crate::nat::NatDecision;
use crate::protocol::HAGroupStatus;
use crate::session::{
    SessionKey, SessionOrigin, SessionTable, SessionTimeouts, TcpCloseClass, TcpHandshakeState,
    reverse_session_key, synced_entry_timeout_ns_with_timeouts,
};

const SEC: u64 = 1_000_000_000;

fn test_decision(snat_port: Option<u16>) -> crate::afxdp::SessionDecision {
    let mut nat = NatDecision::default();
    if let Some(p) = snat_port {
        nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
        nat.rewrite_src_port = Some(p);
    }
    crate::afxdp::SessionDecision {
        resolution: crate::afxdp::ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 1500,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat,
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn test_worker_handle(
    commands: Arc<crate::afxdp::WorkerCommandQueue>,
) -> crate::afxdp::WorkerHandle {
    crate::afxdp::WorkerHandle {
        stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands,
        session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cos_status: Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
        cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
    }
}

fn make_forwarding_with_timeouts(timeouts: SessionTimeouts) -> ForwardingState {
    let mut forwarding = test_forwarding_state_split_rgs();
    forwarding.session_timeouts = timeouts;
    forwarding
        .routes_v4
        .entry("inet.0".to_string())
        .or_default()
        .push(crate::afxdp::RouteEntryV4 {
            prefix: crate::afxdp::PrefixV4::from_net(
                ipnet::Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 0).unwrap(),
            ),
            next_hops: vec![crate::afxdp::RouteNextHopV4 {
                next_hop: Some(Ipv4Addr::new(172, 16, 80, 1)),
                ifindex: 12,
                logical_interface_id: 12,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 5,
            mtu: 0,
            rule_priority: 0,
        });
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[
        crate::SourceNATRuleSnapshot {
            name: "snat-20074".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "pool-20074".to_string(),
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 20_000,
            port_high: 60_000,
            ..crate::SourceNATRuleSnapshot::default()
        },
    ]);
    forwarding
}

fn make_coordinator_with_cap(
    forwarding: ForwardingState,
    event_cap: usize,
    connected: bool,
) -> (
    Coordinator,
    Arc<crate::event_stream::EventStreamWorkerHandle>,
    std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
) {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(forwarding);
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let rate = DataplaneEventRateLimitConfig {
        events_per_second: 0,
        burst: 0,
        session_close_events_per_second: 0,
        session_close_burst: 0,
        session_create_events_per_second: 0,
        session_create_burst: 0,
    };
    let (event_handle, event_rx) = if connected {
        crate::event_stream::test_worker_handle_connected(event_cap, rate)
    } else {
        crate::event_stream::test_worker_handle(event_cap, rate)
    };
    let event_arc = Arc::new(event_handle);
    coordinator
        .event_stream_handle
        .store(Some(Arc::clone(&event_arc)));
    let q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(q)),
        None,
    );
    (coordinator, event_arc, event_rx)
}

fn make_entry(
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    owner_rg_id: i32,
    snat_port: Option<u16>,
    session_id: u64,
) -> SyncedSessionEntry {
    let mut key = test_key();
    key.protocol = protocol;
    key.src_port = src_port;
    key.dst_port = dst_port;
    let mut metadata = test_metadata();
    metadata.owner_rg_id = owner_rg_id;
    metadata.log_session_close = true;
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
        decision: test_decision(snat_port),
        metadata,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol,
        tcp_flags: if protocol == PROTO_TCP { 0x10 } else { 0 },
        generation: 1,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: if protocol == PROTO_TCP {
            TcpHandshakeState::Established.to_wire()
        } else {
            0
        },
        rev_packets: 1,
        fwd_packets: 1,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        source_nat_static: None,
    }
}

fn activate_rg1(coordinator: &Coordinator, t0: u64) {
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                watchdog_timestamp: t0 / SEC + 100_000,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: false,
                ..HAGroupStatus::default()
            },
        ])
        .expect("activate rg1");
}

#[test]
fn established_restamp_clears_opening_timeout_so_post_rebuild_idle_tcp_survives_19992() {
    let timeouts = SessionTimeouts::default();
    let (coordinator, _es, _rx) =
        make_coordinator_with_cap(make_forwarding_with_timeouts(timeouts), 256, true);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    activate_rg1(&coordinator, t0);

    // Simulate a locally opened TCP SYN session stamped with the 20s opening timeout.
    let mut entry = make_entry(PROTO_TCP, 41_001, 443, 1, Some(26_001), 0x19992_01);
    entry.origin = SessionOrigin::ForwardFlow;
    entry.tcp_flags = 0x02;
    entry.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
    entry.expires_after_ns = timeouts.tcp_opening_ns; // 20 s
    entry.created_ns = t0;
    entry.last_activity_ns = t0;
    entry.materialized_workers = 1u128 << 0;
    let fwd_key = entry.key.clone();
    let nat = entry.decision.nat;
    let rev_key = reverse_session_key(&fwd_key, nat);
    let mut rev_entry = entry.clone();
    rev_entry.key = rev_key.clone();
    rev_entry.metadata.is_reverse = true;

    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &rev_entry,
    );

    // Handshake completes: restamp advances shared rows + forward-wire alias to Established.
    let transitioned = restamp_shared_handshakes_established(
        &coordinator.sessions.synced,
        &[(fwd_key.clone(), nat)],
    );
    assert_eq!(transitioned.len(), 1);
    let wire_transitioned = restamp_shared_forward_wire_established(
        &coordinator.sessions.forward_wire,
        &[(fwd_key.clone(), nat)],
    );
    assert_eq!(wire_transitioned.len(), 1);

    let after_fwd = coordinator.sessions.synced.get_cloned(&fwd_key).unwrap();
    assert_eq!(
        after_fwd.tcp_handshake_state,
        TcpHandshakeState::Established.to_wire()
    );
    assert_eq!(
        after_fwd.expires_after_ns, 0,
        "#19992: Established restamp must clear stale 20 s opening timeout"
    );

    // Simulate worker rebuild: clear materialized bits and mark unowned_local_authority.
    coordinator.sessions.synced.with_entry_mut(&fwd_key, |e| {
        if let Some(e) = e {
            e.materialized_workers = 0;
        }
    });
    coordinator.sessions.synced.with_entry_mut(&rev_key, |e| {
        if let Some(e) = e {
            e.materialized_workers = 0;
        }
    });
    {
        let _shard = coordinator.sessions.synced.lock_shard_for(&fwd_key);
        coordinator
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .mark_key_under_shared_lock(&fwd_key);
    }
    {
        let _shard = coordinator.sessions.synced.lock_shard_for(&rev_key);
        coordinator
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .mark_key_under_shared_lock(&rev_key);
    }

    // Idle for 25 s (> 20 s opening, << 1800 s established): MUST survive!
    let rep_25s = coordinator.sweep_shared_sessions_once_at(t0 + 25 * SEC);
    assert_eq!(
        rep_25s.aged, 0,
        "#19992: established idle TCP row must survive past 20 s after worker rebuild"
    );
    assert!(coordinator.synced_session_contains(&fwd_key));

    // Idle for 1805 s (> 1800 s established): MUST age cleanly.
    let rep_1805s = coordinator.sweep_shared_sessions_once_at(t0 + 1805 * SEC);
    assert_eq!(
        rep_1805s.aged, 1,
        "#19992: established idle TCP row must expire after full established timeout"
    );
    assert!(!coordinator.synced_session_contains(&fwd_key));

    // Closing-class window must NOT be cleared by an Established restamp.
    let mut closing = make_entry(PROTO_TCP, 41_002, 443, 1, None, 0x19992_02);
    closing.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
    closing.tcp_close_class = TcpCloseClass::Closing.to_wire();
    closing.expires_after_ns = timeouts.tcp_closing_ns;
    let closing_key = closing.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &closing,
    );
    let _ = restamp_shared_handshakes_established(
        &coordinator.sessions.synced,
        &[(closing_key.clone(), NatDecision::default())],
    );
    assert_eq!(
        coordinator
            .sessions
            .synced
            .get_cloned(&closing_key)
            .unwrap()
            .expires_after_ns,
        timeouts.tcp_closing_ns,
        "#19992: closing-class timeout must be preserved"
    );
}

#[test]
fn imported_ha_session_uses_configured_session_timeouts_for_import_and_sweep_20074() {
    let custom_timeouts = SessionTimeouts::from_seconds(240, 3600, 90);
    let (coordinator, _es, _rx) =
        make_coordinator_with_cap(make_forwarding_with_timeouts(custom_timeouts), 256, true);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();

    // Standby import of an idle UDP session while configured UDP timeout is 3600 s (not default 60 s).
    let entry = make_entry(PROTO_UDP, 42_001, 53, 1, Some(26_101), 0x20074_01);
    let key = entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(entry),
        SyncedImportOutcome::Applied
    );
    let stamped = coordinator.sessions.synced.get_cloned(&key).unwrap();
    assert_eq!(
        stamped.expires_after_ns,
        3600 * SEC,
        "#20074: imported UDP row must receive configured 3600 s timeout, not compiled-in 60 s"
    );

    // Takeover on RG1 and anchor deterministic clock.
    activate_rg1(&coordinator, t0);
    coordinator.sessions.synced.with_entry_mut(&key, |e| {
        if let Some(e) = e {
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.seen_rg_epoch = coordinator.rg_epochs[1].load(Ordering::Acquire);
        }
    });

    // Sweep at +120 s (well past default 60 s, well under configured 3600 s): MUST survive!
    let rep_120s = coordinator.sweep_shared_sessions_once_at(t0 + 120 * SEC);
    assert_eq!(
        rep_120s.aged, 0,
        "#20074: imported UDP row must not expire at 120 s when configured UDP timeout is 3600 s"
    );
    assert!(coordinator.synced_session_contains(&key));

    // Also verify fallback `expires_after_ns == 0` uses configured 3600 s, not compiled-in 60 s.
    coordinator.sessions.synced.with_entry_mut(&key, |e| {
        if let Some(e) = e {
            e.expires_after_ns = 0;
        }
    });
    let rep_fallback_120s = coordinator.sweep_shared_sessions_once_at(t0 + 120 * SEC);
    assert_eq!(
        rep_fallback_120s.aged, 0,
        "#20074: sweeper fallback derivation must use configured 3600 s timeout"
    );

    // Past 3600 s: expires cleanly.
    let rep_3605s = coordinator.sweep_shared_sessions_once_at(t0 + 3605 * SEC);
    assert_eq!(rep_3605s.aged, 1);
    assert!(!coordinator.synced_session_contains(&key));
}

#[test]
fn synced_entry_timeout_matches_worker_upsert_synced_import_parity_20293() {
    let custom_timeouts = SessionTimeouts::from_seconds(300, 120, 45);
    let cases: &[(u8, u8, Option<u64>, u8, u8, u64)] = &[
        (
            PROTO_TCP,
            0x02,
            None,
            0,
            TcpHandshakeState::Opening.to_wire(),
            0,
        ),
        (
            PROTO_TCP,
            0x10,
            None,
            0,
            TcpHandshakeState::HandshakePending.to_wire(),
            0,
        ),
        (
            PROTO_TCP,
            0x12,
            None,
            0,
            TcpHandshakeState::SynAckFirstPending.to_wire(),
            0,
        ),
        (
            PROTO_TCP,
            0x10,
            None,
            0,
            TcpHandshakeState::Established.to_wire(),
            1,
        ),
        (
            PROTO_TCP,
            0x10,
            Some(900 * SEC),
            0,
            TcpHandshakeState::Established.to_wire(),
            1,
        ),
        (
            PROTO_TCP,
            0x11,
            None,
            TcpCloseClass::Closing.to_wire(),
            TcpHandshakeState::Established.to_wire(),
            1,
        ),
        (
            PROTO_TCP,
            0x11,
            None,
            TcpCloseClass::TimeWait.to_wire(),
            TcpHandshakeState::Established.to_wire(),
            1,
        ),
        (
            PROTO_TCP,
            0x04,
            None,
            TcpCloseClass::Reset.to_wire(),
            TcpHandshakeState::Established.to_wire(),
            1,
        ),
        (PROTO_UDP, 0, None, 0, 0, 0),
        (PROTO_UDP, 0, Some(720 * SEC), 0, 0, 0),
        (PROTO_UDP, 0, Some(720 * SEC), 0, 0, 2),
        (PROTO_ICMP, 0, None, 0, 0, 0),
        (PROTO_GRE, 0, None, 0, 0, 0),
    ];

    for (idx, &(proto, tcp_flags, app_override, close_class, hs_wire, rev_pkts)) in
        cases.iter().enumerate()
    {
        let mut table = SessionTable::new();
        table.set_timeouts(custom_timeouts);
        let mut entry = make_entry(proto, 43_100 + idx as u16, 443, 1, None, 0x20293_00 + idx as u64);
        entry.tcp_flags = tcp_flags;
        entry.metadata.inactivity_timeout_ns = app_override;
        entry.tcp_close_class = close_class;
        entry.tcp_handshake_state = hs_wire;
        entry.rev_packets = rev_pkts;
        let key = entry.key.clone();
        let expected = synced_entry_timeout_ns_with_timeouts(
            &custom_timeouts,
            proto,
            tcp_flags,
            app_override,
            close_class,
            hs_wire,
            rev_pkts,
        );
        table.upsert_synced_import(entry.into_session_install(10 * SEC), true, 0, None);
        let worker_timeout_ns = u64::from(table.timeout_secs_for(&key)) * SEC;
        assert_eq!(
            expected, worker_timeout_ns,
            "#20293 parity mismatch at case {idx} (proto={proto}, close={close_class}, hs={hs_wire}, rev={rev_pkts}, app={app_override:?})"
        );
    }
}

#[test]
fn sweeper_rt_flow_close_never_emits_nonzero_packets_with_zero_bytes_20294() {
    let (coordinator, _es, event_rx) =
        make_coordinator_with_cap(make_forwarding_with_timeouts(SessionTimeouts::default()), 256, true);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    activate_rg1(&coordinator, t0);

    let mut entry = make_entry(PROTO_UDP, 44_001, 53, 1, Some(26_201), 0x20294_01);
    entry.fwd_packets = 42;
    entry.rev_packets = 17;
    let key = entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(entry),
        SyncedImportOutcome::Applied
    );
    coordinator.sessions.synced.with_entry_mut(&key, |e| {
        if let Some(e) = e {
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.seen_rg_epoch = coordinator.rg_epochs[1].load(Ordering::Acquire);
        }
    });

    let rep = coordinator.sweep_shared_sessions_once_at(t0 + 70 * SEC);
    assert_eq!(rep.aged, 1);

    let mut saw_rt_flow_close = false;
    let mut saw_ha_close = false;
    let hdr = crate::event_stream::codec::FRAME_HEADER_SIZE;
    while let Ok(frame) = event_rx.try_recv() {
        let payload = frame.as_bytes();
        if payload.len() >= hdr + 1 && payload[4] == crate::event_stream::codec::MSG_SESSION_CLOSE {
            saw_ha_close = true;
        }
        if payload.len() >= hdr + 128
            && payload[4] == crate::event_stream::codec::MSG_SESSION_CLOSE_RT_FLOW
        {
            saw_rt_flow_close = true;
            // Wire offsets from event_stream/codec/rt_flow.rs (after frame header).
            let base = hdr;
            let fwd_packets = u64::from_le_bytes(payload[base + 56..base + 64].try_into().unwrap());
            let fwd_bytes = u64::from_le_bytes(payload[base + 64..base + 72].try_into().unwrap());
            let rev_packets =
                u64::from_le_bytes(payload[base + 112..base + 120].try_into().unwrap());
            let rev_bytes =
                u64::from_le_bytes(payload[base + 120..base + 128].try_into().unwrap());
            assert!(
                !(fwd_packets > 0 && fwd_bytes == 0),
                "#20294: RT_FLOW close must never emit nonzero fwd_packets ({fwd_packets}) with zero fwd_bytes"
            );
            assert!(
                !(rev_packets > 0 && rev_bytes == 0),
                "#20294: RT_FLOW close must never emit nonzero rev_packets ({rev_packets}) with zero rev_bytes"
            );
        }
    }
    assert!(saw_ha_close, "expected HA Close frame");
    assert!(saw_rt_flow_close, "expected RT_FLOW SESSION_CLOSE frame");
}

#[test]
fn sweeper_backlog_continuation_and_scaled_budget_drain_cohort_20092() {
    assert_eq!(sweeper_slice_budget(0), SHARED_SWEEP_REAP_BUDGET);
    assert_eq!(sweeper_slice_budget(1_000), SHARED_SWEEP_REAP_BUDGET);
    assert!(sweeper_slice_budget(32_768) > SHARED_SWEEP_REAP_BUDGET);
    assert_eq!(sweeper_slice_budget(200_000), SHARED_SWEEP_MAX_SLICE_BUDGET);

    let full_report = SharedSweepReport {
        aged: SHARED_SWEEP_REAP_BUDGET,
        ..Default::default()
    };
    assert_eq!(
        sweeper_next_wait_interval(&full_report, SHARED_SWEEP_REAP_BUDGET),
        SHARED_SWEEP_BACKLOG_INTERVAL,
        "#20092: saturated slice must continue at fast backlog cadence (10 ms)"
    );
    let partial_report = SharedSweepReport {
        aged: SHARED_SWEEP_REAP_BUDGET - 1,
        ..Default::default()
    };
    assert_eq!(
        sweeper_next_wait_interval(&partial_report, SHARED_SWEEP_REAP_BUDGET),
        Duration::from_secs(1),
        "#20092: unsaturated slice must return to 1 Hz idle cadence"
    );

    // Populate a 200-session inherited idle cohort across shards and drain
    // with bounded slices (`budget = 64`), verifying backlog continuation and
    // full NAT release.
    let forwarding = make_forwarding_with_timeouts(SessionTimeouts::default());
    let snat_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let (coordinator, _es, _rx) = make_coordinator_with_cap(forwarding, 4096, true);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    let mut keys: Vec<(SessionKey, u16)> = Vec::new();
    for i in 0..200u16 {
        let port = 27_000 + i;
        let entry = make_entry(PROTO_UDP, 45_000 + i, 53, 1, Some(port), 0x20092_000 + i as u64);
        let key = entry.key.clone();
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        keys.push((key, port));
    }
    activate_rg1(&coordinator, t0);
    for (key, _) in &keys {
        coordinator.sessions.synced.with_entry_mut(key, |e| {
            if let Some(e) = e {
                e.created_ns = t0;
                e.last_activity_ns = t0;
            }
        });
    }

    let cursor = AtomicUsize::new(0);
    // Pass 1: self-heal all 200 inherited rows across bounded 64-action slices.
    let mut total_healed = 0usize;
    let mut fast_continuations = 0usize;
    for _ in 0..10 {
        let rep = sweep_shared_sessions_slice(
            coordinator.session_domain(),
            t0 + 70 * SEC,
            &cursor,
            SHARED_SWEEP_REAP_BUDGET,
            None,
        );
        total_healed += rep.self_healed;
        if sweeper_next_wait_interval(&rep, SHARED_SWEEP_REAP_BUDGET)
            == SHARED_SWEEP_BACKLOG_INTERVAL
        {
            fast_continuations += 1;
        }
        if total_healed == keys.len() {
            break;
        }
    }
    assert_eq!(total_healed, keys.len());
    assert!(
        fast_continuations >= 3,
        "#20092: 200 rows at 64/slice must trigger backlog continuation"
    );

    // Pass 2: age all 200 rows after one timeout window past self-heal.
    let mut total_aged = 0usize;
    for _ in 0..10 {
        let rep = sweep_shared_sessions_slice(
            coordinator.session_domain(),
            t0 + 140 * SEC,
            &cursor,
            SHARED_SWEEP_REAP_BUDGET,
            None,
        );
        total_aged += rep.aged;
        if total_aged == keys.len() {
            break;
        }
    }
    assert_eq!(total_aged, keys.len());
    for (key, port) in &keys {
        assert!(!coordinator.synced_session_contains(key));
        assert!(
            !snat_alloc.debug_is_port_occupied(0, *port),
            "#20092: NAT port {port} must be released after backlog drain"
        );
    }
}

#[test]
fn sweeper_failed_close_latches_resync_and_converges_on_drain_20305() {
    // Connected event stream with capacity 1, pre-filled so the sweeper's
    // lossless Close push times out and fails.
    let (coordinator, es, event_rx) = make_coordinator_with_cap(
        make_forwarding_with_timeouts(SessionTimeouts::default()),
        1,
        true,
    );
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    activate_rg1(&coordinator, t0);

    let entry = make_entry(PROTO_UDP, 46_001, 53, 1, Some(28_001), 0x20305_01);
    let key = entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(entry),
        SyncedImportOutcome::Applied
    );
    coordinator.sessions.synced.with_entry_mut(&key, |e| {
        if let Some(e) = e {
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.seen_rg_epoch = coordinator.rg_epochs[1].load(Ordering::Acquire);
        }
    });

    // Occupy the single event-stream queue slot so lossless push times out.
    let filler_entry = make_entry(PROTO_UDP, 46_099, 53, 1, None, 0x20305_99);
    let filler_delta = crate::session::SessionDelta::from_shared(
        &filler_entry,
        crate::session::SessionDeltaKind::Open,
    );
    es.push_delta(&filler_delta, &coordinator.forwarding.zone_name_to_id);

    let rep = coordinator.sweep_shared_sessions_once_at(t0 + 70 * SEC);
    assert_eq!(rep.aged, 1);
    assert!(!coordinator.synced_session_contains(&key));
    assert_eq!(
        es.session_delta_lost_counts().1,
        1,
        "#20305: failed sweeper Close must increment session_delta_lost_close once"
    );
    let latch = &coordinator.sessions.owner_rg_indexes.sweeper_resync;
    assert!(
        latch.is_pending_for_rg(1),
        "#20305: failed sweeper Close must latch durable owner-RG resync obligation"
    );
    assert!(
        latch.has_worker_pending(0),
        "#20305: failed sweeper Close must wake worker delta_recovery resync"
    );
    assert!(latch.take_worker_pending(0));
    assert!(!latch.has_worker_pending(0));

    // While queue is STILL full, another sweep must keep the resync latched
    // and NOT inflate session_delta_lost_close.
    let _ = coordinator.sweep_shared_sessions_once_at(t0 + 71 * SEC);
    assert!(latch.is_pending_for_rg(1));
    assert_eq!(es.session_delta_lost_counts().1, 1);

    // Drain the blocking slot: next sweep flushes the deferred Close and clears the latch.
    let _ = event_rx.try_recv().expect("drain filler frame");
    let _ = coordinator.sweep_shared_sessions_once_at(t0 + 72 * SEC);
    assert!(
        !latch.is_pending_for_rg(1),
        "#20305: resync latch must clear once deferred Close delivers after queue drains"
    );
    let mut delivered_close = false;
    let hdr = crate::event_stream::codec::FRAME_HEADER_SIZE;
    while let Ok(frame) = event_rx.try_recv() {
        let payload = frame.as_bytes();
        if payload.len() >= hdr + 1
            && payload[4] == crate::event_stream::codec::MSG_SESSION_CLOSE
        {
            delivered_close = true;
        }
    }
    assert!(
        delivered_close,
        "#20305: deferred Close must reach the peer once event stream drains"
    );
    assert_eq!(es.session_delta_lost_counts().1, 1);

    // Disconnected stream also latches resync and stays armed.
    let (disc_coord, disc_es, _disc_rx) = make_coordinator_with_cap(
        make_forwarding_with_timeouts(SessionTimeouts::default()),
        16,
        false,
    );
    activate_rg1(&disc_coord, t0);
    let entry2 = make_entry(PROTO_UDP, 46_002, 53, 1, None, 0x20305_02);
    let key2 = entry2.key.clone();
    assert_eq!(
        disc_coord.upsert_synced_session(entry2),
        SyncedImportOutcome::Applied
    );
    disc_coord.sessions.synced.with_entry_mut(&key2, |e| {
        if let Some(e) = e {
            e.created_ns = t0;
            e.last_activity_ns = t0;
            e.seen_rg_epoch = disc_coord.rg_epochs[1].load(Ordering::Acquire);
        }
    });
    let rep2 = disc_coord.sweep_shared_sessions_once_at(t0 + 70 * SEC);
    assert_eq!(rep2.aged, 1);
    assert_eq!(disc_es.session_delta_lost_counts().1, 1);
    assert!(
        disc_coord
            .sessions
            .owner_rg_indexes
            .sweeper_resync
            .is_pending_for_rg(1),
        "#20305: disconnected sweeper Close failure must latch resync obligation"
    );
}

#[test]
fn standby_already_held_rows_sleep_idle_interval_20092() {
    // Standby node (RG1 inactive) with 80 (> SHARED_SWEEP_REAP_BUDGET = 64)
    // peer-synced idle rows already stamped with `first_held_ns != 0`.
    let forwarding = make_forwarding_with_timeouts(SessionTimeouts::default());
    let (coordinator, _es, _rx) = make_coordinator_with_cap(forwarding, 512, true);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: t0 / SEC,
            ..HAGroupStatus::default()
        }])
        .unwrap();

    for i in 0..80u16 {
        let entry = make_entry(PROTO_UDP, 47_000 + i, 53, 1, None, 0x20092_500 + i as u64);
        let key = entry.key.clone();
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        coordinator.sessions.synced.with_entry_mut(&key, |e| {
            if let Some(e) = e {
                e.created_ns = t0;
                e.last_activity_ns = t0;
                // Already held at t0 + 70s, still well inside STALE_SYNCED_CEILING.
                e.first_held_ns = t0 + 70 * SEC;
            }
        });
    }

    let cursor = AtomicUsize::new(0);
    let budget = sweeper_slice_budget(coordinator.sessions.synced.len());
    let report = sweep_shared_sessions_slice(
        coordinator.session_domain(),
        t0 + 80 * SEC,
        &cursor,
        budget,
        None,
    );
    assert!(
        report.held >= 64,
        "premise: standby sweep observed >= 64 already-held rows (got {})",
        report.held
    );
    assert_eq!(
        report.held_stamped, 0,
        "#20092: already-held steady-state rows must not count as newly stamped"
    );
    assert_eq!(
        report.actions(),
        0,
        "#20092: steady-state standby held rows must not count as mutating actions"
    );
    assert_eq!(
        sweeper_next_wait_interval(&report, budget),
        SHARED_SWEEP_INTERVAL,
        "#20092: standby node with >= 64 already-held rows must sleep 1 s, never spin at 100 Hz"
    );
}

#[test]
fn sweeper_overflow_resync_pages_past_channel_cap_and_handles_high_rg_20305() {
    // Small event-stream capacity (64) < live shared rows (320) + high owner RG
    // 70 (which maps to overflow bit 63) so a non-paged restart-from-0 flush
    // could never complete and an RG-63 filter would miss RG 70.
    let forwarding = make_forwarding_with_timeouts(SessionTimeouts::default());
    let (coordinator, es, event_rx) = make_coordinator_with_cap(forwarding, 64, true);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 70,
            active: true,
            watchdog_timestamp: (t0 / SEC) + 100_000,
            ..HAGroupStatus::default()
        }])
        .unwrap();

    // Populate 320 live shared rows in RG 70 (all > channel cap 64 and > 256 page budget).
    for i in 0..320u16 {
        let mut entry = make_entry(PROTO_UDP, 48_000 + i, 53, 70, None, 0x20305_1000 + i as u64);
        entry.created_ns = t0;
        entry.last_activity_ns = t0;
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
    }

    // Overflow `deferred_closes` (> MAX_DEFERRED_SWEEPER_CLOSES = 256) on RG 70.
    let latch = &coordinator.sessions.owner_rg_indexes.sweeper_resync;
    let sample = make_entry(PROTO_UDP, 49_999, 53, 70, None, 0x20305_9999);
    let sample_close = crate::session::SessionDelta::from_shared(
        &sample,
        crate::session::SessionDeltaKind::Close,
    );
    for _ in 0..=(MAX_DEFERRED_SWEEPER_CLOSES + 2) {
        latch.record_close_loss(70, &sample_close);
    }
    assert!(latch.is_pending_for_rg(70));

    // Drain incrementally across ticks while consumer pulls at most 64 frames
    // per step — durable cursor must make forward progress and converge in
    // bounded steps without restarting from index 0.
    let mut open_frames = 0usize;
    let mut close_frames = 0usize;
    let cursor = AtomicUsize::new(0);
    for tick in 0..30u64 {
        let _rep = sweep_shared_sessions_slice(
            coordinator.session_domain(),
            t0 + 5 * SEC + tick * 100_000_000,
            &cursor,
            SHARED_SWEEP_REAP_BUDGET,
            None,
        );
        while let Ok(frame) = event_rx.try_recv() {
            let b = frame.as_bytes();
            if b.len() >= 5 {
                if b[4] == crate::event_stream::codec::MSG_SESSION_OPEN {
                    open_frames += 1;
                } else if b[4] == crate::event_stream::codec::MSG_SESSION_CLOSE {
                    close_frames += 1;
                }
            }
        }
        if !latch.is_pending_for_rg(70) {
            break;
        }
    }
    assert!(
        !latch.is_pending_for_rg(70),
        "#20305: paged overflow resync must converge for RG >= 64 even when live_rows > channel_cap"
    );
    assert_eq!(
        close_frames, MAX_DEFERRED_SWEEPER_CLOSES,
        "#20305: all buffered deferred Closes must be flushed exactly once"
    );
    assert_eq!(
        open_frames, 320,
        "#20305: all 320 live RG-70 rows must export exactly once (no restart-from-0 storm)"
    );
    assert_eq!(
        es.session_delta_lost_counts().1,
        0,
        "#20305: paged retry pushes (`bulk_resync = true`) must not inflate lost-close counter"
    );
}

#[test]
fn all_sessions_export_push_epoch_fence_preserves_concurrent_close_loss_20305() {
    let forwarding = make_forwarding_with_timeouts(SessionTimeouts::default());
    let (coordinator, _es, event_rx) = make_coordinator_with_cap(forwarding, 128, true);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    activate_rg1(&coordinator, t0);

    let entry = make_entry(PROTO_UDP, 49_100, 53, 1, None, 0x20305_a01);
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );

    let latch = &coordinator.sessions.owner_rg_indexes.sweeper_resync;
    let close_delta = crate::session::SessionDelta::from_shared(
        &entry,
        crate::session::SessionDeltaKind::Close,
    );
    latch.record_close_loss(1, &close_delta);
    assert!(latch.is_pending_for_rg(1));

    // Snapshot bulk export BEFORE a concurrent close loss happens on RG 2.
    let export1 = coordinator
        .snapshot_all_sessions_export()
        .expect("snapshot export 1");
    latch.record_close_loss(2, &close_delta);
    assert!(latch.is_pending_for_rg(2));

    // Pushing export1 must NOT erase the newer close loss that raced after snapshot!
    assert_eq!(export1.push().expect("push export 1"), 1);
    while event_rx.try_recv().is_ok() {}
    assert!(
        latch.is_pending_for_rg(2),
        "#20305: AllSessionsExport::push must not clear resync latched after snapshot began"
    );

    // A fresh snapshot with no intervening close loss DOES clear the latch cleanly.
    let export2 = coordinator
        .snapshot_all_sessions_export()
        .expect("snapshot export 2");
    assert_eq!(export2.push().expect("push export 2"), 1);
    while event_rx.try_recv().is_ok() {}
    assert_eq!(
        latch.pending_rg_mask(),
        0,
        "#20305: un-raced AllSessionsExport::push must clear prior sweeper resync latch"
    );
}

#[test]
fn stale_publish_never_regresses_timeout_and_close_class_restamp_clears_1800s_19992() {
    let forwarding = make_forwarding_with_timeouts(SessionTimeouts::default());
    let (coordinator, _es, _rx) = make_coordinator_with_cap(forwarding, 64, true);
    let t0 = crate::afxdp::neighbor::monotonic_nanos();
    activate_rg1(&coordinator, t0);

    // 1. Stale Opening (20s) publish over Established (1800s) must NOT regress timeout to 20s.
    let mut est = make_entry(PROTO_TCP, 49_200, 443, 1, None, 0x19992_b01);
    est.tcp_handshake_state = TcpHandshakeState::Established.to_wire();
    est.expires_after_ns = 1800 * SEC;
    est.created_ns = t0;
    est.last_activity_ns = t0;
    let key = est.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &est,
    );

    let mut stale_opening = est.clone();
    stale_opening.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
    stale_opening.expires_after_ns = 20 * SEC;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &stale_opening,
    );
    let after_opening = coordinator
        .sessions
        .synced
        .get_cloned(&key)
        .expect("shared row");
    assert_eq!(
        after_opening.tcp_handshake_state,
        TcpHandshakeState::Established.to_wire()
    );
    assert_eq!(
        after_opening.expires_after_ns,
        1800 * SEC,
        "#19992: stale Opening publish must never regress Established expires_after_ns to 20 s"
    );

    // 2. Raising close class via `restamp_shared_close_classes` must clear the
    //    stale 1800 s timeout so the sweeper ages the closed row at the short
    //    TCP close window instead of holding it for 30 minutes.
    let pub_close = crate::session::SharedClosePublication {
        key: key.clone(),
        nat: after_opening.decision.nat,
        is_reverse: false,
        session_id: after_opening.session_id,
        close_class: crate::session::TcpCloseClass::TimeWait.to_wire(),
    };
    let raised = crate::afxdp::shared_ops::restamp_shared_close_classes(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &[pub_close],
    );
    assert!(raised >= 1);
    let after_close = coordinator
        .sessions
        .synced
        .get_cloned(&key)
        .expect("shared row after close restamp");
    assert_eq!(
        after_close.tcp_close_class,
        crate::session::TcpCloseClass::TimeWait.to_wire()
    );
    assert_eq!(
        after_close.expires_after_ns, 0,
        "#19992: raise_shared_close_class must clear stale 1800 s expires_after_ns"
    );

    // 3. Stale Established (1800s, close_class=0) publish over TimeWait must NOT
    //    overwrite `expires_after_ns` back to 1800 s!
    let mut stale_est = est.clone();
    stale_est.tcp_close_class = 0;
    stale_est.expires_after_ns = 1800 * SEC;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &stale_est,
    );
    let after_stale_est = coordinator
        .sessions
        .synced
        .get_cloned(&key)
        .expect("shared row after stale est");
    assert_eq!(
        after_stale_est.tcp_close_class,
        crate::session::TcpCloseClass::TimeWait.to_wire()
    );
    assert_eq!(
        after_stale_est.expires_after_ns, 0,
        "#19992: stale Established publish over TimeWait must not restore 1800 s timeout"
    );
}
