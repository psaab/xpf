//! #19318: RT_FLOW SESSION_CLOSE (and sibling-worker close deltas + BPF
//! conntrack mirror counters) must preserve BOTH forward and reverse packet &
//! byte volume (plus responder TCP flags) accounted across sibling workers
//! under multi-queue RSS / SNAT, without per-packet shared locks or
//! double-counting.

use super::*;
use std::net::{IpAddr, Ipv4Addr};

const RT_FLOW_EVENT_SESSION_CLOSE: u8 = 2;

fn unlimited_event_stream() -> (
    crate::event_stream::EventStreamWorkerHandle,
    std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
) {
    crate::event_stream::test_worker_handle(
        128,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    )
}

fn snat_forward_key(src_port: u16, dst_port: u16, protocol: u8) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn snat_decision(nat_src_port: u16) -> SessionDecision {
    SessionDecision {
        resolution: crate::afxdp::testfx::test_resolution(),
        nat: crate::nat::NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
            rewrite_src_port: Some(nat_src_port),
            ..crate::nat::NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn base_metadata(is_reverse: bool) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        ingress_zone: if is_reverse { 2 } else { 1 },
        egress_zone: if is_reverse { 1 } else { 2 },
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: if is_reverse { 0 } else { 10 },
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        nat_scope_ifindex: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse,
        forward_wire_alias_origin: false,
        nat64_reverse: None,
        log_session_init: true,
        log_session_close: true,
        policy_id: 7,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DecodedRtFlowCloseCounters {
    session_id: u64,
    fwd_packets: u64,
    fwd_bytes: u64,
    rev_packets: u64,
    rev_bytes: u64,
    tcp_flags: u8,
    close_reason: u8,
}

fn collect_rt_flow_close_counters(
    rx: &std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
) -> Vec<DecodedRtFlowCloseCounters> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|frame| {
            let payload = frame.dataplane_event_payload()?;
            let event_type = payload[52];
            if event_type != RT_FLOW_EVENT_SESSION_CLOSE {
                return None;
            }
            Some(DecodedRtFlowCloseCounters {
                session_id: u64::from_le_bytes(payload[152..160].try_into().unwrap()),
                fwd_packets: u64::from_le_bytes(payload[56..64].try_into().unwrap()),
                fwd_bytes: u64::from_le_bytes(payload[64..72].try_into().unwrap()),
                rev_packets: u64::from_le_bytes(payload[112..120].try_into().unwrap()),
                rev_bytes: u64::from_le_bytes(payload[120..128].try_into().unwrap()),
                tcp_flags: payload[145],
                close_reason: payload[134],
            })
        })
        .collect()
}

fn flush_deltas_for_close_test(
    deltas: &[SessionDelta],
    current_sessions: Option<&mut crate::session::SessionTable>,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    es: &crate::event_stream::EventStreamWorkerHandle,
) {
    let forwarding = ForwardingState::default();
    let ident = BindingIdentity {
        slot: 0,
        worker_id: 0,
        queue_id: 0,
        interface: Arc::from("ge-0/0/0"),
        ifindex: 10,
    };
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let recent_session_deltas = Arc::new(Mutex::new(VecDeque::new()));
    let runtime_channel = crate::afxdp::types::RuntimeViewChannel::default();
    let runtime_reader = runtime_channel.reader();
    let mut worker_wedged = false;
    let mut bulk_wedged = false;
    let _ = flush_session_deltas(
        &ident,
        None,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        deltas,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        &recent_session_deltas,
        &peer_worker_commands,
        crate::afxdp::empty_worker_commands_by_id(),
        &Some(es.clone()),
        &forwarding,
        &runtime_reader,
        &mut worker_wedged,
        &mut bulk_wedged,
        current_sessions,
    );
}

fn new_connected_worker(indexes: &SharedSessionOwnerRgIndexes) -> crate::session::SessionTable {
    let mut table = crate::session::SessionTable::new();
    table.set_shared_counter_registry(Arc::clone(&indexes.session_counters));
    table
}

fn replicate_worker_local_pair(
    worker: &mut crate::session::SessionTable,
    fwd_key: &SessionKey,
    rev_key: &SessionKey,
    decision: SessionDecision,
    rev_decision: SessionDecision,
    session_id: u64,
    now_ns: u64,
    origin: SessionOrigin,
    wire_fwd_packets: u64,
    wire_rev_packets: u64,
) {
    assert!(worker.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: fwd_key.clone(),
            decision,
            metadata: base_metadata(false),
            source_nat_static: None,
            origin,
            now_ns,
            protocol: fwd_key.protocol,
            tcp_flags: 0x02,
            generation: 0,
            session_id,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: wire_fwd_packets,
            rev_packets: wire_rev_packets,
        },
        false,
    ));
    assert!(worker.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: rev_key.clone(),
            decision: rev_decision,
            metadata: base_metadata(true),
            source_nat_static: None,
            origin,
            now_ns,
            protocol: fwd_key.protocol,
            tcp_flags: 0x02,
            generation: 0,
            session_id,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
        },
        false,
    ));
    let _ = worker.drain_deltas(64);
}

fn install_and_replicate_snat_pair(
    worker_a: &mut crate::session::SessionTable,
    worker_b: &mut crate::session::SessionTable,
    fwd_key: &SessionKey,
    decision: SessionDecision,
    now_ns: u64,
) -> (SessionKey, SessionDecision, u64) {
    let fwd_meta = base_metadata(false);
    let rev_key = reverse_session_key(fwd_key, decision.nat);
    let rev_decision = SessionDecision {
        resolution: decision.resolution,
        nat: decision.nat.reverse(
            fwd_key.src_ip,
            fwd_key.dst_ip,
            fwd_key.src_port,
            fwd_key.dst_port,
        ),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let rev_meta = base_metadata(true);

    let installed = worker_a.install_with_protocol_with_origin(
        fwd_key.clone(),
        decision,
        fwd_meta,
        SessionOrigin::ForwardFlow,
        now_ns,
        fwd_key.protocol,
        0x02,
    );
    assert!(installed, "worker A forward install must succeed");
    let session_id = worker_a.session_id_for(fwd_key);
    assert_ne!(session_id, 0);

    let rev_installed = worker_a.install_with_protocol_with_origin_and_source_nat_with_session_id(
        rev_key.clone(),
        rev_decision,
        rev_meta,
        SessionOrigin::ReverseFlow,
        now_ns,
        fwd_key.protocol,
        0x02,
        None,
        session_id,
    );
    assert!(rev_installed, "worker A reverse install must succeed");

    replicate_worker_local_pair(
        worker_b,
        fwd_key,
        &rev_key,
        decision,
        rev_decision,
        session_id,
        now_ns,
        SessionOrigin::WorkerLocalImport,
        0,
        0,
    );

    let _ = worker_a.drain_deltas(64);
    (rev_key, rev_decision, session_id)
}

#[test]
fn split_worker_expiry_b_before_a_carries_reply_volume_19318() {
    let t0 = 10_000_000_000u64;
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_indexes = SharedSessionOwnerRgIndexes::default();

    let mut worker_a = new_connected_worker(&shared_indexes);
    let mut worker_b = new_connected_worker(&shared_indexes);
    let fwd_key = snat_forward_key(40001, 443, PROTO_TCP);
    let decision = snat_decision(50001);
    let (rev_key, _, session_id) =
        install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);

    // Worker A accounts 4 forward packets (4 * 120 = 480 bytes).
    for i in 0..4u64 {
        let _ = worker_a.account_packet_at(&fwd_key, 120, 0x10, 0, t0 + (i + 1) * 1_000_000);
    }
    // Sibling Worker B accounts 7 reply packets (7 * 350 = 2450 bytes) with PSH|ACK.
    for i in 0..7u64 {
        let _ = worker_b.account_packet_at(&rev_key, 350, 0x18, 0, t0 + (i + 1) * 1_000_000);
    }

    // Worker B expires FIRST, then Worker A expires.
    let expire_ns = t0 + 1_900_000_000_000;
    let _ = worker_b.expire_stale_entries(expire_ns);
    let b_deltas = worker_b.drain_deltas(64);
    assert!(
        b_deltas.iter().all(|d| d.kind != SessionDeltaKind::Close),
        "WorkerLocalImport replica B must not emit a duplicate Close delta"
    );

    let _ = worker_a.expire_stale_entries(expire_ns);
    let a_deltas = worker_a.drain_deltas(64);
    let closes: Vec<_> = a_deltas
        .iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(closes.len(), 1, "authoring worker A must emit exactly one Close");
    assert_eq!(closes[0].counters.fwd_packets, 4);
    assert_eq!(closes[0].counters.fwd_bytes, 480);
    assert_eq!(closes[0].counters.rev_packets, 7);
    assert_eq!(closes[0].counters.rev_bytes, 2450);
    assert_ne!(
        closes[0].observed_tcp_flags & 0x08,
        0,
        "responder PSH flag accounted on worker B must be merged into Close delta"
    );
    assert_eq!(
        shared_indexes.session_counters.active_incarnation_count(),
        0,
        "harvesting Close must reclaim the registry incarnation"
    );

    let (es, rx) = unlimited_event_stream();
    flush_deltas_for_close_test(
        &a_deltas,
        Some(&mut worker_a),
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_indexes,
        &es,
    );
    let frames = collect_rt_flow_close_counters(&rx);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].session_id, session_id);
    assert_eq!(frames[0].fwd_packets, 4);
    assert_eq!(frames[0].fwd_bytes, 480);
    assert_eq!(frames[0].rev_packets, 7);
    assert_eq!(frames[0].rev_bytes, 2450);
    assert_ne!(frames[0].tcp_flags & 0x08, 0);
}

#[test]
fn split_worker_expiry_a_before_b_carries_reply_volume_19318() {
    let t0 = 20_000_000_000u64;
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_indexes = SharedSessionOwnerRgIndexes::default();

    let mut worker_a = new_connected_worker(&shared_indexes);
    let mut worker_b = new_connected_worker(&shared_indexes);
    let fwd_key = snat_forward_key(40002, 53, PROTO_UDP);
    let decision = snat_decision(50002);
    let (rev_key, _, session_id) =
        install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);

    // Worker A accounts 2 forward UDP packets (2 * 80 = 160 bytes).
    for i in 0..2u64 {
        let _ = worker_a.account_packet_at(&fwd_key, 80, 0, 0, t0 + (i + 1) * 1_000_000);
    }
    // Sibling Worker B accounts 5 reply UDP packets (5 * 512 = 2560 bytes).
    for i in 0..5u64 {
        let _ = worker_b.account_packet_at(&rev_key, 512, 0, 0, t0 + (i + 1) * 1_000_000);
    }

    // Worker A expires FIRST (before Worker B expires or processes DeleteSynced!).
    let expire_ns = t0 + 120_000_000_000;
    let _ = worker_a.expire_stale_entries(expire_ns);
    let a_deltas = worker_a.drain_deltas(64);
    assert_eq!(a_deltas.len(), 1);
    assert_eq!(a_deltas[0].kind, SessionDeltaKind::Close);
    assert_eq!(a_deltas[0].counters.fwd_packets, 2);
    assert_eq!(a_deltas[0].counters.fwd_bytes, 160);
    assert_eq!(a_deltas[0].counters.rev_packets, 5);
    assert_eq!(a_deltas[0].counters.rev_bytes, 2560);

    let (es, rx) = unlimited_event_stream();
    flush_deltas_for_close_test(
        &a_deltas,
        Some(&mut worker_a),
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_indexes,
        &es,
    );
    let frames = collect_rt_flow_close_counters(&rx);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].session_id, session_id);
    assert_eq!(frames[0].fwd_packets, 2);
    assert_eq!(frames[0].fwd_bytes, 160);
    assert_eq!(frames[0].rev_packets, 5);
    assert_eq!(frames[0].rev_bytes, 2560);

    // Worker B expires later without emitting a duplicate close or leaking a zombie entry.
    let _ = worker_b.expire_stale_entries(expire_ns);
    assert!(worker_b.drain_deltas(64).is_empty());
    assert_eq!(
        shared_indexes.session_counters.active_incarnation_count(),
        0,
        "late sibling expiry after Close harvest must not leave an orphaned incarnation"
    );
}

#[test]
fn split_worker_control_close_carries_reply_volume_both_orders_19318() {
    let t0 = 30_000_000_000u64;
    for (b_first, reason) in [(true, 7u8), (false, 8u8)] {
        let shared_indexes = SharedSessionOwnerRgIndexes::default();
        let mut worker_a = new_connected_worker(&shared_indexes);
        let mut worker_b = new_connected_worker(&shared_indexes);
        let fwd_key = snat_forward_key(if b_first { 40003 } else { 40004 }, 80, PROTO_TCP);
        let decision = snat_decision(if b_first { 50003 } else { 50004 });
        let (rev_key, _, _) =
            install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);

        let _ = worker_a.account_packet_at(&fwd_key, 200, 0x10, 0, t0 + 1_000_000);
        for i in 0..3u64 {
            let _ = worker_b.account_packet_at(&rev_key, 400, 0x18, 0, t0 + (i + 2) * 1_000_000);
        }

        if b_first {
            worker_b.delete_with_control_close(&fwd_key, reason);
            worker_a.delete_with_control_close(&fwd_key, reason);
        } else {
            worker_a.delete_with_control_close(&fwd_key, reason);
            worker_b.delete_with_control_close(&fwd_key, reason);
        }

        assert!(worker_b.drain_deltas(64).is_empty());
        let a_deltas = worker_a.drain_deltas(64);
        assert_eq!(a_deltas.len(), 1);
        assert_eq!(a_deltas[0].tcp_close_class, reason);
        assert_eq!(a_deltas[0].counters.fwd_packets, 1);
        assert_eq!(a_deltas[0].counters.fwd_bytes, 200);
        assert_eq!(a_deltas[0].counters.rev_packets, 3, "b_first={b_first}");
        assert_eq!(a_deltas[0].counters.rev_bytes, 1200, "b_first={b_first}");
        assert_ne!(a_deltas[0].observed_tcp_flags & 0x08, 0);
        assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
    }
}

#[test]
fn three_worker_additive_merge_no_double_count_and_same_worker_control_19318() {
    let t0 = 40_000_000_000u64;
    let shared_indexes = SharedSessionOwnerRgIndexes::default();
    let mut worker_a = new_connected_worker(&shared_indexes);
    let mut worker_b = new_connected_worker(&shared_indexes);
    let mut worker_c = new_connected_worker(&shared_indexes);

    let fwd_key = snat_forward_key(40010, 8443, PROTO_TCP);
    let decision = snat_decision(50010);
    let (rev_key, rev_decision, session_id) =
        install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);
    replicate_worker_local_pair(
        &mut worker_c,
        &fwd_key,
        &rev_key,
        decision,
        rev_decision,
        session_id,
        t0,
        SessionOrigin::WorkerLocalImport,
        0,
        0,
    );

    // Worker A: 4 fwd (400 B), 2 rev (600 B).
    for i in 0..4u64 {
        let _ = worker_a.account_packet_at(&fwd_key, 100, 0x10, 0, t0 + (i + 1) * 1_000_000);
    }
    for i in 0..2u64 {
        let _ = worker_a.account_packet_at(&rev_key, 300, 0x10, 0, t0 + (i + 5) * 1_000_000);
    }
    // Worker B: 3 fwd (450 B), 5 rev (2500 B).
    for i in 0..3u64 {
        let _ = worker_b.account_packet_at(&fwd_key, 150, 0x10, 0, t0 + (i + 10) * 1_000_000);
    }
    for i in 0..5u64 {
        let _ = worker_b.account_packet_at(&rev_key, 500, 0x18, 0, t0 + (i + 20) * 1_000_000);
    }
    // Worker C: 6 rev (3600 B, FIN|ACK).
    for i in 0..6u64 {
        let _ = worker_c.account_packet_at(&rev_key, 600, 0x11, 0, t0 + (i + 30) * 1_000_000);
    }

    // Live non-destructive conntrack merge sees all 3 workers immediately.
    let live_merged = worker_a.merged_counters_for_live_key(
        &fwd_key,
        crate::session::SessionCounters {
            fwd_packets: 4,
            fwd_bytes: 400,
            rev_packets: 2,
            rev_bytes: 600,
        },
    );
    assert_eq!(live_merged.fwd_packets, 7);
    assert_eq!(live_merged.fwd_bytes, 850);
    assert_eq!(live_merged.rev_packets, 13);
    assert_eq!(live_merged.rev_bytes, 6700);

    // Expire B first, keep C live while A expires, then expire C.
    let expire_ns = t0 + 1_900_000_000_000;
    let _ = worker_b.expire_stale_entries(expire_ns);
    let _ = worker_a.expire_stale_entries(expire_ns);
    let _ = worker_c.expire_stale_entries(expire_ns);

    let a_deltas = worker_a.drain_deltas(64);
    assert_eq!(a_deltas.len(), 1);
    assert_eq!(a_deltas[0].counters.fwd_packets, 7);
    assert_eq!(a_deltas[0].counters.fwd_bytes, 850);
    assert_eq!(a_deltas[0].counters.rev_packets, 13);
    assert_eq!(a_deltas[0].counters.rev_bytes, 6700);
    assert_eq!(a_deltas[0].observed_tcp_flags & 0x19, 0x19);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);

    // Same-worker control: both forward and reverse land on worker A only.
    let t2 = expire_ns + 10_000_000_000;
    let fwd_key2 = snat_forward_key(40011, 8443, PROTO_TCP);
    let decision2 = snat_decision(50011);
    let (rev_key2, _, _) =
        install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key2, decision2, t2);
    let _ = worker_a.account_packet_at(&fwd_key2, 111, 0x10, 0, t2 + 1_000_000);
    let _ = worker_a.account_packet_at(&rev_key2, 222, 0x10, 0, t2 + 2_000_000);
    assert_eq!(
        shared_indexes.session_counters.active_incarnation_count(),
        0,
        "authoring worker alone must never allocate registry slots"
    );
    let expire_ns2 = t2 + 1_900_000_000_000;
    let _ = worker_a.expire_stale_entries(expire_ns2);
    let _ = worker_b.expire_stale_entries(expire_ns2);
    let deltas2 = worker_a.drain_deltas(64);
    assert_eq!(deltas2.len(), 1);
    assert_eq!(deltas2[0].counters.fwd_packets, 1);
    assert_eq!(deltas2[0].counters.fwd_bytes, 111);
    assert_eq!(deltas2[0].counters.rev_packets, 1);
    assert_eq!(deltas2[0].counters.rev_bytes, 222);
}

#[test]
fn split_worker_flow_cache_probe_hit_admission_and_rollback_19318() {
    let t0 = 50_000_000_000u64;
    let shared_indexes = SharedSessionOwnerRgIndexes::default();
    let mut worker_a = new_connected_worker(&shared_indexes);
    let mut worker_b = new_connected_worker(&shared_indexes);

    let fwd_key = snat_forward_key(40020, 443, PROTO_TCP);
    let decision = snat_decision(50020);
    let (rev_key, _, _) =
        install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);

    let _ = worker_a.account_packet_at(&fwd_key, 100, 0x10, 0, t0 + 1_000_000);

    // Deferring flow-cache probe hit on B that is DROPPED (rolled back) must
    // NOT pollute the shared counter registry.
    let live_drop = worker_b.probe_hit_deferring_state_update_with_ack(
        &rev_key,
        t0 + 2_000_000,
        999,
        0x18,
        900,
        0,
        None,
    );
    assert!(live_drop);
    let _ = worker_b.rollback_dropped_probe_hit(&rev_key, 999, 0x18);
    assert_eq!(
        shared_indexes.session_counters.active_incarnation_count(),
        0,
        "rolled-back probe hit must not register sibling counters"
    );

    // Two ADMITTED flow-cache probe hits on B (300 B + 450 B) MUST reach A's Close.
    for (idx, len) in [(0u64, 300u64), (1u64, 450u64)] {
        let live = worker_b.probe_hit_deferring_state_update_with_ack(
            &rev_key,
            t0 + (3 + idx) * 1_000_000,
            len,
            0x18,
            len.saturating_sub(40) as u32,
            0,
            None,
        );
        assert!(live);
        worker_b.emit_probe_hit_state_update(&rev_key);
    }

    let expire_ns = t0 + 1_900_000_000_000;
    let _ = worker_a.expire_stale_entries(expire_ns);
    let _ = worker_b.expire_stale_entries(expire_ns);
    let a_deltas = worker_a.drain_deltas(64);
    assert_eq!(a_deltas.len(), 1);
    assert_eq!(a_deltas[0].counters.fwd_packets, 1);
    assert_eq!(a_deltas[0].counters.fwd_bytes, 100);
    assert_eq!(a_deltas[0].counters.rev_packets, 2);
    assert_eq!(a_deltas[0].counters.rev_bytes, 750);
    assert_ne!(a_deltas[0].observed_tcp_flags & 0x08, 0);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
}

#[test]
fn split_worker_ha_wire_seed_reimport_and_shared_promote_no_double_count_19318() {
    let t0 = 60_000_000_000u64;
    let shared_indexes = SharedSessionOwnerRgIndexes::default();
    let mut worker_a = new_connected_worker(&shared_indexes);
    let mut worker_b = new_connected_worker(&shared_indexes);

    let fwd_key = snat_forward_key(40030, 443, PROTO_TCP);
    let decision = snat_decision(50030);
    let rev_key = reverse_session_key(&fwd_key, decision.nat);
    let rev_decision = SessionDecision {
        resolution: decision.resolution,
        nat: decision.nat.reverse(
            fwd_key.src_ip,
            fwd_key.dst_ip,
            fwd_key.src_port,
            fwd_key.dst_port,
        ),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let session_id = (1u64 << 48) | 0x19318;

    // Both workers import the HA-synced session seeded with peer wire counts
    // (fwd=100, rev=80).
    replicate_worker_local_pair(
        &mut worker_a,
        &fwd_key,
        &rev_key,
        decision,
        rev_decision,
        session_id,
        t0,
        SessionOrigin::SyncImport,
        100,
        80,
    );
    replicate_worker_local_pair(
        &mut worker_b,
        &fwd_key,
        &rev_key,
        decision,
        rev_decision,
        session_id,
        t0,
        SessionOrigin::SyncImport,
        100,
        80,
    );

    // Failover: worker A promotes in-place to SharedPromote and accounts 10 fwd
    // packets (1000 B).
    let _ = worker_a.update_session(
        crate::session::SessionUpdate {
            key: &fwd_key,
            decision,
            metadata: base_metadata(false),
            origin: SessionOrigin::SharedPromote,
            now_ns: t0 + 1_000_000,
            protocol: PROTO_TCP,
            tcp_flags: 0x10,
            ack: None,
        },
        false,
    );
    let _ = worker_a.drain_deltas(64);
    for i in 0..10u64 {
        let _ = worker_a.account_packet_at(&fwd_key, 100, 0x10, 0, t0 + (i + 2) * 1_000_000);
    }

    // Sibling worker B accounts 20 reply packets (20 * 1000 = 20000 B), then
    // receives a same-incarnation re-import (RemovalKind::Replace carrying wire
    // baseline fwd=110, rev=100), then accounts 5 MORE reply packets (5000 B).
    for i in 0..20u64 {
        let _ = worker_b.account_packet_at(&rev_key, 1000, 0x18, 0, t0 + (i + 20) * 1_000_000);
    }
    replicate_worker_local_pair(
        &mut worker_b,
        &fwd_key,
        &rev_key,
        decision,
        rev_decision,
        session_id,
        t0 + 50_000_000,
        SessionOrigin::SyncImport,
        110,
        100,
    );
    for i in 0..5u64 {
        let _ = worker_b.account_packet_at(&rev_key, 1000, 0x10, 0, t0 + (i + 60) * 1_000_000);
    }

    // Worker A closes: must carry wire(100, 80) + A(10, 1000) + B(25, 25000),
    // with ZERO double-counting of wire seeds or A's own SharedPromote slot!
    let expire_ns = t0 + 1_900_000_000_000;
    let _ = worker_a.expire_stale_entries(expire_ns);
    let _ = worker_b.expire_stale_entries(expire_ns);
    let a_deltas = worker_a.drain_deltas(64);
    let closes: Vec<_> = a_deltas
        .iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(closes.len(), 1);
    assert_eq!(closes[0].counters.fwd_packets, 110);
    assert_eq!(closes[0].counters.fwd_bytes, 1000);
    assert_eq!(closes[0].counters.rev_packets, 105);
    assert_eq!(closes[0].counters.rev_bytes, 25_000);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
}

#[test]
fn split_worker_reverse_only_fallback_and_reincarnation_isolation_19318() {
    let t0 = 70_000_000_000u64;
    let shared_indexes = SharedSessionOwnerRgIndexes::default();
    let mut worker_a = new_connected_worker(&shared_indexes);
    let mut worker_b = new_connected_worker(&shared_indexes);

    let fwd_key = snat_forward_key(40040, 53, PROTO_UDP);
    let decision = snat_decision(50040);
    let rev_key = reverse_session_key(&fwd_key, decision.nat);
    let rev_decision = SessionDecision {
        resolution: decision.resolution,
        nat: decision.nat.reverse(
            fwd_key.src_ip,
            fwd_key.dst_ip,
            fwd_key.src_port,
            fwd_key.dst_port,
        ),
        install_table_domain: 0,
        install_table_check: 0,
    };

    assert!(worker_a.install_with_protocol_with_origin(
        fwd_key.clone(),
        decision,
        base_metadata(false),
        SessionOrigin::ForwardFlow,
        t0,
        PROTO_UDP,
        0,
    ));
    let id_1 = worker_a.session_id_for(&fwd_key);
    let _ = worker_a.drain_deltas(64);

    // Worker B holds ONLY the reverse companion (no forward entry K).
    assert!(worker_b.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: rev_key.clone(),
            decision: rev_decision,
            metadata: base_metadata(true),
            source_nat_static: None,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: t0,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            generation: 0,
            session_id: id_1,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
        },
        false,
    ));
    let _ = worker_a.account_packet_at(&fwd_key, 90, 0, 0, t0 + 1_000_000);
    for i in 0..4u64 {
        let _ = worker_b.account_packet_at(&rev_key, 250, 0, 0, t0 + (i + 2) * 1_000_000);
    }

    // Incarnation 1 closes on A while B still holds reverse-only R.
    let t1 = t0 + 120_000_000_000;
    let _ = worker_a.expire_stale_entries(t1);
    let close_1 = worker_a.drain_deltas(64);
    assert_eq!(close_1.len(), 1);
    assert_eq!(close_1[0].session_id, id_1);
    assert_eq!(close_1[0].counters.fwd_packets, 1);
    assert_eq!(close_1[0].counters.fwd_bytes, 90);
    assert_eq!(close_1[0].counters.rev_packets, 4);
    assert_eq!(close_1[0].counters.rev_bytes, 1000);

    // Reincarnation on the exact same 5-tuple with a new session_id (id_2)
    // must NOT inherit id_1's counters, and id_1's late expiry on B must not
    // touch id_2.
    assert!(worker_a.install_with_protocol_with_origin(
        fwd_key.clone(),
        decision,
        base_metadata(false),
        SessionOrigin::ForwardFlow,
        t1 + 1_000_000,
        PROTO_UDP,
        0,
    ));
    let id_2 = worker_a.session_id_for(&fwd_key);
    assert_ne!(id_2, id_1);
    let _ = worker_a.drain_deltas(64);
    let _ = worker_a.account_packet_at(&fwd_key, 77, 0, 0, t1 + 2_000_000);
    // Late expiry of id_1 on worker B.
    let _ = worker_b.expire_stale_entries(t1 + 3_000_000);
    // Replicate id_2 to worker B and account 1 reply packet (333 B).
    replicate_worker_local_pair(
        &mut worker_b,
        &fwd_key,
        &rev_key,
        decision,
        rev_decision,
        id_2,
        t1 + 4_000_000,
        SessionOrigin::WorkerLocalImport,
        0,
        0,
    );
    let _ = worker_b.account_packet_at(&rev_key, 333, 0, 0, t1 + 5_000_000);

    let t2 = t1 + 120_000_000_000;
    let _ = worker_a.expire_stale_entries(t2);
    let _ = worker_b.expire_stale_entries(t2);
    let close_2 = worker_a.drain_deltas(64);
    assert_eq!(close_2.len(), 1);
    assert_eq!(close_2[0].session_id, id_2);
    assert_eq!(close_2[0].counters.fwd_packets, 1);
    assert_eq!(close_2[0].counters.fwd_bytes, 77);
    assert_eq!(close_2[0].counters.rev_packets, 1);
    assert_eq!(close_2[0].counters.rev_bytes, 333);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
}

#[test]
fn worker_loop_wires_shared_counter_registry_and_drop_cleans_up_19318() {
    // Source-level wiring guard: reverting the single startup line in
    // `worker_loop` would disconnect every production worker from
    // `shared_owner_rg_indexes.session_counters`.
    let loop_src = include_str!("worker/loop_body/mod.rs");
    assert!(
        loop_src.contains("sessions.set_shared_counter_registry("),
        "worker_loop must wire sessions.set_shared_counter_registry(&shared_owner_rg_indexes.session_counters)"
    );

    // Drop and peer-sync delete cleanup: dropping a worker table or calling
    // `delete()` (`PeerSync` / `LocalSiblingFanout`) must detach all live slots
    // back to zero active incarnations.
    let t0 = 80_000_000_000u64;
    let shared_indexes = SharedSessionOwnerRgIndexes::default();
    let mut worker_a = new_connected_worker(&shared_indexes);
    let mut worker_b = new_connected_worker(&shared_indexes);
    let fwd_key = snat_forward_key(40050, 443, PROTO_TCP);
    let decision = snat_decision(50050);
    let (rev_key, _, _) =
        install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);
    let _ = worker_b.account_packet_at(&rev_key, 200, 0x10, 0, t0 + 1_000_000);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 1);
    worker_b.delete(&fwd_key);
    assert_eq!(
        shared_indexes.session_counters.active_incarnation_count(),
        0,
        "PeerSync/sibling delete must detach live slot without leaking an incarnation"
    );

    let fwd_key2 = snat_forward_key(40051, 443, PROTO_TCP);
    let decision2 = snat_decision(50051);
    let (rev_key2, _, _) =
        install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key2, decision2, t0);
    let _ = worker_b.account_packet_at(&rev_key2, 200, 0x10, 0, t0 + 2_000_000);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 1);
    drop(worker_b);
    assert_eq!(
        shared_indexes.session_counters.active_incarnation_count(),
        0,
        "dropping a SessionTable must detach all live sibling counter slots"
    );
}

#[test]
fn mirrored_counters_preserves_split_worker_directions_19318() {
    let owner_a = crate::session::SessionCounters {
        fwd_packets: 100,
        fwd_bytes: 15_000,
        rev_packets: 0,
        rev_bytes: 0,
    };
    let sibling_b = crate::session::SessionCounters {
        fwd_packets: 0,
        fwd_bytes: 0,
        rev_packets: 50,
        rev_bytes: 75_000,
    };
    let owner_a_later = crate::session::SessionCounters {
        fwd_packets: 120,
        fwd_bytes: 18_000,
        rev_packets: 0,
        rev_bytes: 0,
    };

    let row = crate::afxdp::bpf_map::mirrored_counters((0, 0, 0, 0), &owner_a);
    assert_eq!(row, (100, 15_000, 0, 0));
    let row = crate::afxdp::bpf_map::mirrored_counters(row, &sibling_b);
    assert_eq!(
        row,
        (100, 15_000, 50, 75_000),
        "sibling B reverse refresh must not zero out owner A forward counters"
    );
    let row = crate::afxdp::bpf_map::mirrored_counters(row, &owner_a_later);
    assert_eq!(
        row,
        (120, 18_000, 50, 75_000),
        "owner A forward refresh must not zero out sibling B reverse counters"
    );
}

#[test]
fn demote_owner_rg_standby_reimport_failback_shared_promote_no_double_count_19318() {
    let t0 = 90_000_000_000u64;
    for b_retired_before_demote in [false, true] {
        let shared_indexes = SharedSessionOwnerRgIndexes::default();
        let mut worker_a = new_connected_worker(&shared_indexes);
        let mut worker_b = new_connected_worker(&shared_indexes);

        let fwd_key = snat_forward_key(if b_retired_before_demote { 40060 } else { 40061 }, 443, PROTO_TCP);
        let decision = snat_decision(if b_retired_before_demote { 50060 } else { 50061 });
        let (rev_key, rev_decision, session_id) =
            install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);

        for i in 0..10u64 {
            let _ = worker_a.account_packet_at(&fwd_key, 100, 0x10, 0, t0 + (i + 1) * 1_000_000);
        }
        for i in 0..20u64 {
            let _ = worker_b.account_packet_at(&rev_key, 1000, 0x18, 0, t0 + (i + 1) * 1_000_000);
        }
        if b_retired_before_demote {
            let _ = worker_b.expire_stale_entries(t0 + 1_900_000_000_000);
            assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 1);
        }

        // RG 1 demotes to standby on both workers: live slots and pre-demotion
        // retired records must be cleared so standby leaks nothing.
        let _ = worker_a.demote_owner_rg(1);
        let _ = worker_b.demote_owner_rg(1);
        assert_eq!(
            shared_indexes.session_counters.active_incarnation_count(),
            0,
            "demote_owner_rg must clear standby counter incarnations (b_retired={b_retired_before_demote})"
        );

        // Standby re-imports peer state carrying wire totals (fwd=15, rev=25).
        let t1 = t0 + 2_000_000_000_000;
        replicate_worker_local_pair(
            &mut worker_a,
            &fwd_key,
            &rev_key,
            decision,
            rev_decision,
            session_id,
            t1,
            SessionOrigin::SyncImport,
            15,
            25,
        );
        replicate_worker_local_pair(
            &mut worker_b,
            &fwd_key,
            &rev_key,
            decision,
            rev_decision,
            session_id,
            t1,
            SessionOrigin::SyncImport,
            15,
            25,
        );

        // Failback: worker A promotes to SharedPromote and accounts 3 fwd (300 B);
        // worker B serves 4 rev (4000 B).
        let _ = worker_a.update_session(
            crate::session::SessionUpdate {
                key: &fwd_key,
                decision,
                metadata: base_metadata(false),
                origin: SessionOrigin::SharedPromote,
                now_ns: t1 + 1_000_000,
                protocol: PROTO_TCP,
                tcp_flags: 0x10,
                ack: None,
            },
            false,
        );
        let _ = worker_a.drain_deltas(64);
        for i in 0..3u64 {
            let _ = worker_a.account_packet_at(&fwd_key, 100, 0x10, 0, t1 + (i + 2) * 1_000_000);
        }
        for i in 0..4u64 {
            let _ = worker_b.account_packet_at(&rev_key, 1000, 0x10, 0, t1 + (i + 10) * 1_000_000);
        }

        // Also exercise SharedPromote forward Replace (must detach, NOT fold into retired).
        let mut temp_promote = new_connected_worker(&shared_indexes);
        let fwd_key_rep = snat_forward_key(if b_retired_before_demote { 40062 } else { 40063 }, 443, PROTO_TCP);
        let dec_rep = snat_decision(if b_retired_before_demote { 50062 } else { 50063 });
        let rev_key_rep = reverse_session_key(&fwd_key_rep, dec_rep.nat);
        let rev_dec_rep = SessionDecision {
            resolution: dec_rep.resolution,
            nat: dec_rep.nat.reverse(
                fwd_key_rep.src_ip,
                fwd_key_rep.dst_ip,
                fwd_key_rep.src_port,
                fwd_key_rep.dst_port,
            ),
            install_table_domain: 0,
            install_table_check: 0,
        };
        let rep_id = (2u64 << 48) | if b_retired_before_demote { 0x62 } else { 0x63 };
        replicate_worker_local_pair(
            &mut temp_promote,
            &fwd_key_rep,
            &rev_key_rep,
            dec_rep,
            rev_dec_rep,
            rep_id,
            t1,
            SessionOrigin::SharedPromote,
            10,
            0,
        );
        let _ = temp_promote.account_packet_at(&fwd_key_rep, 100, 0x10, 0, t1 + 1_000_000);
        assert!(temp_promote.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: fwd_key_rep.clone(),
                decision: dec_rep,
                metadata: base_metadata(false),
                source_nat_static: None,
                origin: SessionOrigin::SyncImport,
                now_ns: t1 + 2_000_000,
                protocol: PROTO_TCP,
                tcp_flags: 0x10,
                generation: 0,
                session_id: rep_id,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 11,
                rev_packets: 0,
            },
            true,
        ));
        drop(temp_promote);

        // Expire failback flow: exact wire(15,25) + A(3,300) + B(4,4000) and zero leaks.
        let t2 = t1 + 1_900_000_000_000;
        let _ = worker_a.expire_stale_entries(t2);
        let _ = worker_b.expire_stale_entries(t2);
        let closes: Vec<_> = worker_a
            .drain_deltas(64)
            .into_iter()
            .filter(|d| d.kind == SessionDeltaKind::Close)
            .collect();
        assert_eq!(closes.len(), 1);
        assert_eq!(closes[0].counters.fwd_packets, 18);
        assert_eq!(closes[0].counters.fwd_bytes, 300);
        assert_eq!(closes[0].counters.rev_packets, 29);
        assert_eq!(closes[0].counters.rev_bytes, 4000);
        assert_eq!(
            shared_indexes.session_counters.active_incarnation_count(),
            0,
            "failback close + SharedPromote Replace must leave 0 leaked incarnations"
        );
    }
}

#[test]
fn conntrack_refresh_rejects_stale_session_id_on_tuple_reuse_v4_and_v6_19318() {
    use crate::afxdp::bpf_map::{
        CONNTRACK_TEST_MAP_FD, ConntrackPublishResult, SESS_STATE_ESTABLISHED,
        clear_conntrack_rows_for_test, conntrack_row_for_test, publish_bpf_conntrack_entry,
        refresh_bpf_conntrack_last_seen,
    };
    use std::net::Ipv6Addr;

    let policy = crate::policy::PolicyState::default();
    let t0 = 100_000_000_000u64;

    let key_v4 = snat_forward_key(40070, 443, PROTO_TCP);
    let key_v6 = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 10)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 20)),
        src_port: 40070,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    for (key, v4_fd, v6_fd) in [
        (key_v4, CONNTRACK_TEST_MAP_FD, -1),
        (key_v6, -1, CONNTRACK_TEST_MAP_FD),
    ] {
        clear_conntrack_rows_for_test();
        let decision = SessionDecision {
            resolution: crate::afxdp::testfx::test_resolution(),
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        let meta = base_metadata(false);
        let stale_id = (1u64 << 48) | 0x1001;
        let live_id = (1u64 << 48) | 0x2002;

        // Live BPF row belongs to the NEW incarnation (`live_id`).
        assert_eq!(
            publish_bpf_conntrack_entry(
                v4_fd,
                v6_fd,
                &key,
                decision,
                &meta,
                0,
                0,
                live_id,
                1800,
                SessionOrigin::ForwardFlow,
                SESS_STATE_ESTABLISHED,
            ),
            ConntrackPublishResult::Written
        );

        let shared_indexes = SharedSessionOwnerRgIndexes::default();
        let mut live_owner = new_connected_worker(&shared_indexes);
        let mut live_sibling = new_connected_worker(&shared_indexes);
        let rev_key = reverse_session_key(&key, decision.nat);
        assert!(live_owner.install_with_protocol_with_origin_and_source_nat_with_session_id(
            key.clone(),
            decision,
            meta.clone(),
            SessionOrigin::ForwardFlow,
            t0,
            PROTO_TCP,
            0x10,
            None,
            live_id,
        ));
        replicate_worker_local_pair(
            &mut live_sibling,
            &key,
            &rev_key,
            decision,
            decision,
            live_id,
            t0,
            SessionOrigin::WorkerLocalImport,
            0,
            0,
        );
        let _ = live_owner.account_packet_at(&key, 100, 0x10, 0, t0 + 1_000_000);
        let _ = live_owner.account_packet_at(&key, 100, 0x10, 0, t0 + 2_000_000);
        let _ = live_sibling.account_packet_at(&rev_key, 150, 0x10, 0, t0 + 3_000_000);

        // Seed live incarnation's combined volume onto the BPF row: fwd=(2,200), rev=(1,150).
        let _ = refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &live_owner,
            &policy,
            t0 + 5_000_000,
            0,
            4096,
        );
        let row_live = conntrack_row_for_test(&key).expect("live row");
        assert_eq!(row_live.session_id, live_id);
        assert_eq!(row_live.fwd_packets, 2);
        assert_eq!(row_live.fwd_bytes, 200);
        assert_eq!(row_live.rev_packets, 1);
        assert_eq!(row_live.rev_bytes, 150);

        // Stale worker still holds the OLD incarnation (`stale_id`) with huge counters.
        let mut stale_worker = new_connected_worker(&shared_indexes);
        assert!(stale_worker.install_with_protocol_with_origin_and_source_nat_with_session_id(
            key.clone(),
            decision,
            meta.clone(),
            SessionOrigin::ForwardFlow,
            t0,
            PROTO_TCP,
            0x10,
            None,
            stale_id,
        ));
        for i in 0..50u64 {
            let _ = stale_worker.account_packet_at(&key, 1000, 0x10, 0, t0 + (i + 1) * 1_000_000);
        }
        let _ = refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &stale_worker,
            &policy,
            t0 + 10_000_000,
            0,
            4096,
        );
        let row_after_stale = conntrack_row_for_test(&key).expect("row after stale refresh");
        assert_eq!(
            (
                row_after_stale.fwd_packets,
                row_after_stale.fwd_bytes,
                row_after_stale.rev_packets,
                row_after_stale.rev_bytes,
            ),
            (2, 200, 1, 150),
            "stale incarnation refresh must NEVER poison newer incarnation's BPF counters (af={})",
            key.addr_family
        );
    }
}

#[test]
fn local_sibling_fanout_and_revalidation_close_order_preserve_counters_19318() {
    // Source-level ordering invariants:
    // 1. revalidation::delete_terminal_half must emit_close_delta_with_snapshot
    //    BEFORE replicate_session_delete_repairing.
    let reval_src = include_str!("session_glue/revalidation.rs");
    let emit_pos = reval_src
        .find("sessions.emit_close_delta_with_snapshot(")
        .expect("revalidation emit_close_delta_with_snapshot");
    let rep_pos = reval_src[emit_pos..]
        .find("replicate_session_delete_repairing(")
        .expect("revalidation replicate_session_delete_repairing after emit");
    assert!(
        rep_pos > 0,
        "revalidation must emit/harvest close BEFORE fanning out sibling deletes"
    );

    // 2. session_delta::flush_session_deltas_inner must harvest residual
    //    sibling counters BEFORE replicate_session_delete_conditional / repairing.
    let delta_src = include_str!("session_delta.rs");
    let harvest_pos = delta_src
        .find("let residual_sibling_counters =")
        .expect("residual_sibling_counters harvest");
    let fanout_pos = delta_src
        .find("replicate_session_delete_conditional(")
        .expect("replicate_session_delete_conditional");
    assert!(
        harvest_pos < fanout_pos,
        "flush_session_deltas_inner must harvest residual counters BEFORE sibling delete fan-out"
    );

    // Behavioral test: sibling `delete_retiring_sibling_counters` (LocalSiblingFanout
    // / LocalCloseRetirement / purge) running BEFORE owner close preserves B's
    // counters; running AFTER owner close leaves 0 leaked incarnations.
    let t0 = 110_000_000_000u64;
    for b_first in [true, false] {
        let shared_indexes = SharedSessionOwnerRgIndexes::default();
        let mut worker_a = new_connected_worker(&shared_indexes);
        let mut worker_b = new_connected_worker(&shared_indexes);
        let fwd_key = snat_forward_key(if b_first { 40080 } else { 40081 }, 443, PROTO_TCP);
        let decision = snat_decision(if b_first { 50080 } else { 50081 });
        let (rev_key, _, session_id) =
            install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);

        let _ = worker_a.account_packet_at(&fwd_key, 120, 0x10, 0, t0 + 1_000_000);
        for i in 0..6u64 {
            let _ = worker_b.account_packet_at(&rev_key, 250, 0x18, 0, t0 + (i + 2) * 1_000_000);
        }

        let snap = worker_a.close_snapshot_for(&fwd_key).expect("snapshot");
        if b_first {
            worker_b.delete_retiring_sibling_counters(&fwd_key);
            worker_a.delete_retiring_sibling_counters(&fwd_key);
            worker_a.emit_close_delta_with_snapshot(
                fwd_key.clone(),
                decision,
                base_metadata(false),
                SessionOrigin::ForwardFlow,
                false,
                session_id,
                snap,
            );
        } else {
            worker_a.delete_retiring_sibling_counters(&fwd_key);
            worker_a.emit_close_delta_with_snapshot(
                fwd_key.clone(),
                decision,
                base_metadata(false),
                SessionOrigin::ForwardFlow,
                false,
                session_id,
                snap,
            );
            worker_b.delete_retiring_sibling_counters(&fwd_key);
        }

        let a_deltas = worker_a.drain_deltas(64);
        assert_eq!(a_deltas.len(), 1);
        assert_eq!(a_deltas[0].counters.fwd_packets, 1);
        assert_eq!(a_deltas[0].counters.fwd_bytes, 120);
        assert_eq!(a_deltas[0].counters.rev_packets, 6, "b_first={b_first}");
        assert_eq!(a_deltas[0].counters.rev_bytes, 1500, "b_first={b_first}");
        assert_ne!(a_deltas[0].observed_tcp_flags & 0x08, 0);
        assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
    }
}

#[test]
fn refresh_in_place_detaches_stale_sibling_slot_on_origin_or_nat_change_19318() {
    let t0 = 120_000_000_000u64;
    let shared_indexes = SharedSessionOwnerRgIndexes::default();

    // (a) Origin transition out of `(is_peer_synced() || SharedPromote)` via
    // `update_session` -> `ForwardFlow` detaches slot (never folds into
    // `retired`, preventing self-double-count on close).
    let mut worker_a = new_connected_worker(&shared_indexes);
    let mut worker_b = new_connected_worker(&shared_indexes);
    let fwd_key = snat_forward_key(40090, 443, PROTO_TCP);
    let decision = snat_decision(50090);
    let (rev_key, _, _) =
        install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);
    for i in 0..5u64 {
        let _ = worker_b.account_packet_at(&rev_key, 100, 0x10, 0, t0 + (i + 1) * 1_000_000);
    }
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 1);

    assert!(worker_b.update_session(
        crate::session::SessionUpdate {
            key: &fwd_key,
            decision,
            metadata: base_metadata(false),
            origin: SessionOrigin::ForwardFlow,
            now_ns: t0 + 10_000_000,
            protocol: PROTO_TCP,
            tcp_flags: 0x10,
            ack: None,
        },
        false,
    ));
    let _ = worker_b.drain_deltas(64);
    assert_eq!(
        shared_indexes.session_counters.active_incarnation_count(),
        0,
        "transitioning out of sibling-eligible origin must detach live slot"
    );
    let _ = worker_b.account_packet_at(&rev_key, 100, 0x10, 0, t0 + 20_000_000);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
    let _ = worker_b.expire_stale_entries(t0 + 1_900_000_000_000);
    let closes: Vec<_> = worker_b
        .drain_deltas(64)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(closes.len(), 1);
    assert_eq!(closes[0].counters.rev_packets, 6);
    assert_eq!(closes[0].counters.rev_bytes, 600);

    // (b) In-place NAT reindex on a reverse-only fallback `SharedPromote` row
    // updates its derived `forward_key`: pre-reindex counts stay under the old
    // `forward_key`, and post-reindex packets re-attach under the new one.
    let mut rev_worker = new_connected_worker(&shared_indexes);
    let fwd_key_1 = snat_forward_key(40091, 53, PROTO_UDP);
    let dec_1 = snat_decision(50091);
    let rev_key_shared = reverse_session_key(&fwd_key_1, dec_1.nat);
    let rev_dec_1 = SessionDecision {
        resolution: dec_1.resolution,
        nat: dec_1.nat.reverse(
            fwd_key_1.src_ip,
            fwd_key_1.dst_ip,
            fwd_key_1.src_port,
            fwd_key_1.dst_port,
        ),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let fwd_key_2 = snat_forward_key(40092, 53, PROTO_UDP);
    let rev_dec_2 = SessionDecision {
        resolution: dec_1.resolution,
        nat: dec_1.nat.reverse(
            fwd_key_2.src_ip,
            fwd_key_2.dst_ip,
            fwd_key_2.src_port,
            fwd_key_2.dst_port,
        ),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let rev_id = (3u64 << 48) | 0x91;
    assert!(rev_worker.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: rev_key_shared.clone(),
            decision: rev_dec_1,
            metadata: base_metadata(true),
            source_nat_static: None,
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: t0,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            generation: 0,
            session_id: rev_id,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
        },
        false,
    ));
    for i in 0..3u64 {
        let _ = rev_worker.account_packet_at(&rev_key_shared, 100, 0, 0, t0 + (i + 1) * 1_000_000);
    }
    assert!(rev_worker.update_session(
        crate::session::SessionUpdate {
            key: &rev_key_shared,
            decision: rev_dec_2,
            metadata: base_metadata(true),
            origin: SessionOrigin::SharedPromote,
            now_ns: t0 + 10_000_000,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            ack: None,
        },
        false,
    ));
    for i in 0..2u64 {
        let _ = rev_worker.account_packet_at(&rev_key_shared, 200, 0, 0, t0 + (i + 20) * 1_000_000);
    }
    let old_harvest = shared_indexes
        .session_counters
        .harvest_and_remove(&fwd_key_1, rev_id, 0, None);
    assert_eq!(old_harvest.counters.rev_packets, 3);
    assert_eq!(old_harvest.counters.rev_bytes, 300);
    let new_harvest = shared_indexes
        .session_counters
        .harvest_and_remove(&fwd_key_2, rev_id, 0, None);
    assert_eq!(new_harvest.counters.rev_packets, 2);
    assert_eq!(new_harvest.counters.rev_bytes, 400);
    drop(rev_worker);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
}

#[test]
fn worker_counter_slot_is_64b_aligned_and_seqlock_tear_free_19318() {
    assert_eq!(
        crate::session::worker_counter_slot_layout_for_test(),
        (64, 64),
        "WorkerCounterSlot must be exactly 64 B size and 64 B aligned (one cache line)"
    );

    let t0 = 130_000_000_000u64;
    let shared_indexes = SharedSessionOwnerRgIndexes::default();
    let mut worker_a = new_connected_worker(&shared_indexes);
    let mut worker_b = new_connected_worker(&shared_indexes);
    let fwd_key = snat_forward_key(40095, 443, PROTO_TCP);
    let decision = snat_decision(50095);
    let (rev_key, _, session_id) =
        install_and_replicate_snat_pair(&mut worker_a, &mut worker_b, &fwd_key, decision, t0);

    // Account packet #1 before spawning so the sibling counter slot is
    // registered and non-zero immediately when both threads cross the barrier.
    let _ = worker_b.account_packet_at(&rev_key, 100, 0x18, 0, t0 + 1_000);

    let registry_reader = Arc::clone(&shared_indexes.session_counters);
    let fwd_key_reader = fwd_key.clone();
    let start = Arc::new(std::sync::Barrier::new(2));
    let start_reader = Arc::clone(&start);
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_reader = Arc::clone(&done);

    let reader = std::thread::spawn(move || {
        let mut observed_nonzero = 0u64;
        let mut prev_pkts = 0u64;
        start_reader.wait();
        loop {
            let snap = registry_reader.snapshot_siblings(&fwd_key_reader, session_id, 0, None);
            assert_eq!(
                snap.counters.rev_bytes,
                snap.counters.rev_packets * 100,
                "seqlock snapshot must never tear packets ({}) vs bytes ({})",
                snap.counters.rev_packets,
                snap.counters.rev_bytes
            );
            assert!(
                snap.counters.rev_packets >= prev_pkts,
                "observed packets must be monotonic"
            );
            prev_pkts = snap.counters.rev_packets;
            if snap.counters.rev_packets > 0 {
                observed_nonzero += 1;
            }
            if done_reader.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
        }
        observed_nonzero
    });

    start.wait();
    for i in 1..5_000u64 {
        let _ = worker_b.account_packet_at(&rev_key, 100, 0x18, 0, t0 + (i + 1) * 1_000);
    }
    done.store(true, std::sync::atomic::Ordering::Release);
    let observed_nonzero = reader.join().expect("reader thread clean");
    assert!(
        observed_nonzero > 0,
        "seqlock reader must observe live snapshots"
    );

    // Harvest on A while B still holds the slot, then retire B.
    let expire_ns = t0 + 1_900_000_000_000;
    let _ = worker_a.expire_stale_entries(expire_ns);
    let _ = worker_b.expire_stale_entries(expire_ns);
    let closes = worker_a.drain_deltas(64);
    assert_eq!(closes.len(), 1);
    assert_eq!(closes[0].counters.rev_packets, 5_000);
    assert_eq!(closes[0].counters.rev_bytes, 500_000);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
}

#[test]
fn retired_only_fifo_stays_bounded_across_healthy_cycles_with_pinned_orphan_19318() {
    let t0 = 140_000_000_000u64;
    let shared_indexes = SharedSessionOwnerRgIndexes::default();
    let mut worker_b = new_connected_worker(&shared_indexes);
    let decision = snat_decision(50120);

    // Pick session_ids that all land on shard 0 so the pinned oldest orphan
    // blocks head-of-queue popping and exercises compaction in `note_retired_only`.
    let target_shard = 0usize;
    let mut next_candidate_id = 1u64;
    let mut next_shard_session_id = || {
        loop {
            let id = next_candidate_id;
            next_candidate_id += 1;
            if crate::session::SessionCounterRegistry::shard_index_for_test(id) == target_shard {
                return id;
            }
        }
    };

    // Pin 1 oldest retired-only orphan on `target_shard` (B retires, owner never closes).
    let orphan_id = next_shard_session_id();
    let orphan_fwd = snat_forward_key(41000, 443, PROTO_UDP);
    let orphan_rev = reverse_session_key(&orphan_fwd, decision.nat);
    let orphan_rev_decision = SessionDecision {
        nat: decision.nat.reverse(
            orphan_fwd.src_ip,
            orphan_fwd.dst_ip,
            orphan_fwd.src_port,
            orphan_fwd.dst_port,
        ),
        ..decision
    };
    assert!(worker_b.upsert_synced_with_origin(
        SessionInstall {
            key: orphan_rev.clone(),
            decision: orphan_rev_decision,
            metadata: base_metadata(true),
            origin: SessionOrigin::WorkerLocalImport,
            now_ns: t0,
            protocol: PROTO_UDP,
            tcp_flags: 0,
            generation: 1,
            session_id: orphan_id,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: 0,
            rev_packets: 0,
            source_nat_static: None,
        },
        true,
    ));
    let _ = worker_b.account_packet_at(&orphan_rev, 80, 0, 0, t0 + 1_000);
    worker_b.delete_retiring_sibling_counters(&orphan_rev);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 1);

    // Run 2,000 healthy B-before-A retire + harvest cycles on the SAME shard.
    // Without front-draining + compaction, `retired_only_fifo` would grow
    // unboundedly behind the pinned head orphan (`2001` entries).
    for cycle in 0..2_000u64 {
        let sid = next_shard_session_id();
        let fwd_key = snat_forward_key(42000 + (cycle % 10_000) as u16, 443, PROTO_UDP);
        let rev_key = reverse_session_key(&fwd_key, decision.nat);
        let rev_decision = SessionDecision {
            nat: decision.nat.reverse(
                fwd_key.src_ip,
                fwd_key.dst_ip,
                fwd_key.src_port,
                fwd_key.dst_port,
            ),
            ..decision
        };
        assert!(worker_b.upsert_synced_with_origin(
            SessionInstall {
                key: rev_key.clone(),
                decision: rev_decision,
                metadata: base_metadata(true),
                origin: SessionOrigin::WorkerLocalImport,
                now_ns: t0 + cycle * 1_000,
                protocol: PROTO_UDP,
                tcp_flags: 0,
                generation: 1,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            true,
        ));
        let _ = worker_b.account_packet_at(&rev_key, 100, 0, 0, t0 + cycle * 1_000 + 500);
        worker_b.delete_retiring_sibling_counters(&rev_key);
        let snap = shared_indexes
            .session_counters
            .harvest_and_remove(&fwd_key, sid, 0, None);
        assert_eq!(snap.counters.rev_packets, 1);
        assert_eq!(snap.counters.rev_bytes, 100);
    }

    assert_eq!(
        shared_indexes.session_counters.active_incarnation_count(),
        1,
        "only the 1 pinned orphan should remain active"
    );
    assert!(
        shared_indexes.session_counters.retired_only_fifo_len() <= 256,
        "retired_only_fifo must stay bounded under healthy B-before-A cycles even with a pinned head orphan (got {})",
        shared_indexes.session_counters.retired_only_fifo_len()
    );

    // Finally harvest the pinned orphan and confirm complete cleanup.
    let orphan_snap = shared_indexes
        .session_counters
        .harvest_and_remove(&orphan_fwd, orphan_id, 0, None);
    assert_eq!(orphan_snap.counters.rev_packets, 1);
    assert_eq!(orphan_snap.counters.rev_bytes, 80);
    assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
}

#[test]
fn revalidation_and_purge_close_of_serving_peer_synced_forward_no_double_count_19318() {
    use crate::afxdp::bpf_map::SteeringMap;
    use crate::afxdp::session_glue::{
        SharedSessionRefs, revalidation::delete_terminal_half, teardown_purge_forward,
    };
    use crate::afxdp::types::{ForwardingState, RuntimeViewChannel};

    let t0 = 150_000_000_000u64;
    let forwarding = ForwardingState::default();
    let runtime_channel = RuntimeViewChannel::default();
    let runtime_reader = runtime_channel.reader();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let worker_commands_by_id = crate::afxdp::empty_worker_commands_by_id();

    // --- Part A: revalidation `delete_terminal_half` on a serving `SyncImport`
    // forward row must NOT double-count its own volume while still harvesting
    // sibling worker B's reverse volume.
    {
        let mut worker_a = new_connected_worker(&shared_indexes);
        let mut worker_b = new_connected_worker(&shared_indexes);
        let fwd_key = snat_forward_key(43001, 443, PROTO_TCP);
        let decision = snat_decision(53001);
        let rev_key = reverse_session_key(&fwd_key, decision.nat);
        let rev_decision = SessionDecision {
            nat: decision.nat.reverse(
                fwd_key.src_ip,
                fwd_key.dst_ip,
                fwd_key.src_port,
                fwd_key.dst_port,
            ),
            ..decision
        };
        let sid = 99_43001u64;

        assert!(worker_a.upsert_synced_with_origin(
            SessionInstall {
                key: fwd_key.clone(),
                decision,
                metadata: base_metadata(false),
                origin: SessionOrigin::SyncImport,
                now_ns: t0,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 1,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            true,
        ));
        assert!(worker_b.upsert_synced_with_origin(
            SessionInstall {
                key: rev_key.clone(),
                decision: rev_decision,
                metadata: base_metadata(true),
                origin: SessionOrigin::WorkerLocalImport,
                now_ns: t0,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 1,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            true,
        ));

        for i in 0..4u64 {
            let _ = worker_a.account_packet_at(&fwd_key, 100, 0x18, 0, t0 + (i + 1) * 1_000);
        }
        for i in 0..7u64 {
            let _ = worker_b.account_packet_at(&rev_key, 100, 0x10, 0, t0 + (i + 10) * 1_000);
        }

        let refs = SharedSessionRefs::detached(
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_indexes,
            &peer_worker_commands,
            worker_commands_by_id,
        );
        delete_terminal_half(
            0,
            &mut worker_a,
            SteeringMap::unshared_for_test(-1),
            refs,
            &forwarding,
            &fwd_key,
            decision,
            &base_metadata(false),
            SessionOrigin::SyncImport,
        );
        let closes = worker_a.drain_deltas(16);
        assert_eq!(closes.len(), 1);
        assert_eq!(
            closes[0].counters.fwd_packets, 4,
            "revalidation close must not self-double-count serving SyncImport forward row"
        );
        assert_eq!(closes[0].counters.fwd_bytes, 400);
        assert_eq!(
            closes[0].counters.rev_packets, 7,
            "revalidation close must still harvest sibling B reverse counters"
        );
        assert_eq!(closes[0].counters.rev_bytes, 700);
        worker_b.delete_retiring_sibling_counters(&rev_key);
        assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
    }

    // --- Part B: `teardown_purge_forward` (non-Declined) on a serving
    // `SyncImport` forward row must NOT double-count its own volume while still
    // harvesting sibling worker B's reverse volume.
    {
        let mut worker_a = new_connected_worker(&shared_indexes);
        let mut worker_b = new_connected_worker(&shared_indexes);
        let fwd_key = snat_forward_key(43002, 443, PROTO_TCP);
        let decision = snat_decision(53002);
        let rev_key = reverse_session_key(&fwd_key, decision.nat);
        let rev_decision = SessionDecision {
            nat: decision.nat.reverse(
                fwd_key.src_ip,
                fwd_key.dst_ip,
                fwd_key.src_port,
                fwd_key.dst_port,
            ),
            ..decision
        };
        let sid = 99_43002u64;

        assert!(worker_a.upsert_synced_with_origin(
            SessionInstall {
                key: fwd_key.clone(),
                decision,
                metadata: base_metadata(false),
                origin: SessionOrigin::SyncImport,
                now_ns: t0,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 1,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            true,
        ));
        assert!(worker_b.upsert_synced_with_origin(
            SessionInstall {
                key: rev_key.clone(),
                decision: rev_decision,
                metadata: base_metadata(true),
                origin: SessionOrigin::WorkerLocalImport,
                now_ns: t0,
                protocol: PROTO_TCP,
                tcp_flags: 0,
                generation: 1,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            true,
        ));

        for i in 0..3u64 {
            let _ = worker_a.account_packet_at(&fwd_key, 100, 0x18, 0, t0 + (i + 1) * 1_000);
        }
        for i in 0..5u64 {
            let _ = worker_b.account_packet_at(&rev_key, 100, 0x10, 0, t0 + (i + 10) * 1_000);
        }

        let purged = teardown_purge_forward(
            &mut worker_a,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_indexes,
            &forwarding,
            &runtime_reader,
            &fwd_key,
            &decision,
            &base_metadata(false),
            SessionOrigin::SyncImport,
            t0 + 1_000_000,
            0,
        );
        assert!(purged, "empty shared_sessions must take the non-Declined close path");
        let closes = worker_a.drain_deltas(16);
        assert_eq!(closes.len(), 1);
        assert_eq!(
            closes[0].counters.fwd_packets, 3,
            "purge close must not self-double-count serving SyncImport forward row"
        );
        assert_eq!(closes[0].counters.fwd_bytes, 300);
        assert_eq!(
            closes[0].counters.rev_packets, 5,
            "purge close must still harvest sibling B reverse counters"
        );
        assert_eq!(closes[0].counters.rev_bytes, 500);
        worker_b.delete_retiring_sibling_counters(&rev_key);
        assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
    }

    // --- Part C: `teardown_purge_forward` when `SharedRemoval::Declined` (no
    // Close emitted) MUST retire A's local volume so the true owner harvests it.
    {
        let mut owner_c = new_connected_worker(&shared_indexes);
        let mut sibling_a = new_connected_worker(&shared_indexes);
        let fwd_key = snat_forward_key(43003, 443, PROTO_TCP);
        let decision = snat_decision(53003);
        let (_, _, sid) =
            install_and_replicate_snat_pair(&mut owner_c, &mut sibling_a, &fwd_key, decision, t0);
        let _ = owner_c.account_packet_at(&fwd_key, 100, 0x18, 0, t0 + 1_000);
        for i in 0..3u64 {
            let _ = sibling_a.account_packet_at(&fwd_key, 100, 0x18, 0, t0 + (i + 2) * 1_000);
        }

        // Seed shared_sessions with a different `install_table_domain` so
        // `remove_shared_session_if` returns `SharedRemoval::Declined`.
        let mut newer_decision = decision;
        newer_decision.install_table_domain = decision.install_table_domain.wrapping_add(1);
        shared_sessions.lock().unwrap().insert(
            fwd_key.clone(),
            SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
                key: fwd_key.clone(),
                decision: newer_decision,
                metadata: base_metadata(false),
                source_nat_static: None,
                leak_incarnation: 0,
                origin: SessionOrigin::ForwardFlow,
                protocol: PROTO_TCP,
                tcp_flags: 0x10,
                generation: 2,
                session_id: sid,
                tcp_close_class: 0,
                tcp_handshake_state: 0,
                rev_packets: 0,
                fwd_packets: 1,
                sibling_last_seen_ns: 0,
                last_served_ns: 0,
                pptp_call_ids: 0,
                persistent_lease_hold: None,
            },
        );

        let purged = teardown_purge_forward(
            &mut sibling_a,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_indexes,
            &forwarding,
            &runtime_reader,
            &fwd_key,
            &decision,
            &base_metadata(false),
            SessionOrigin::WorkerLocalImport,
            t0 + 1_000_000,
            1,
        );
        assert!(!purged, "mismatched install_table_domain must return Declined");
        assert!(
            sibling_a.drain_deltas(16).is_empty(),
            "Declined purge must not emit a Close delta"
        );
        shared_sessions.lock().unwrap().remove(&fwd_key);

        let _ = owner_c.expire_stale_entries(t0 + 1_900_000_000_000);
        let closes = owner_c.drain_deltas(16);
        assert_eq!(closes.len(), 1);
        assert_eq!(
            closes[0].counters.fwd_packets, 4,
            "Declined purge must retire sibling_a's 3 packets for owner_c's close harvest"
        );
        assert_eq!(closes[0].counters.fwd_bytes, 400);
        assert_eq!(shared_indexes.session_counters.active_incarnation_count(), 0);
    }
}
