// #19223: owner-RG export must not count a backpressured (retained, retried)
// tombstone as dropped when the per-worker export buffer is full.
//
// Under multi-page exports (> EXPORT_BUFFER_CAP_ENTRIES = 8192 deltas), a full
// `ExportBufferState` is the normal steady state while Go drains pages.
// `run_export_slice` drains matching tombstones via
// `SessionTable::take_tombstones_for_export` before advancing the open walk.
// When `push_export_tombstone` returns `Err(ExportBufferFull)`, the refused
// tombstone stays in `SessionTable::tombstone_log` and the open cursor pauses
// (`ResumeAt(state.cursor)`) until the control thread drains room — the
// tombstone is NEVER dropped.
//
// Pre-fix, `push_export_tombstone` incremented `export_dropped` on
// `ExportBufferFull`, so any session close while the buffer was full caused
// `OwnerRgExportWait::wait_and_collect` to abort the entire export window
// (`owner-RG export incomplete: tombstone dropped for seq=...`), blocking HA
// cold-prime convergence under churn. Genuine tombstone loss (overflowing
// `MAX_TOMBSTONES_FOR_EXPORT` in `tombstone_log`, transferred via
// `note_export_tombstone_drops`) must still increment `export_dropped` and
// fail `wait_and_collect` closed.

use super::*;
use crate::afxdp::coordinator::WorkerRuntimeRecord;
use crate::afxdp::worker_runtime::WorkerRuntimeAtomics;
use crate::nat::NatDecision;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};

fn test_worker_handle(commands: Arc<crate::afxdp::WorkerCommandQueue>) -> WorkerHandle {
    WorkerHandle {
        stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands,
        session_export_ack: Arc::new(AtomicU64::new(0)),
        cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: Arc::new(WorkerRuntimeAtomics::new()),
        cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
    }
}

fn export_key(src_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 192, 23, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 23)),
        src_port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn export_decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 23, 1))),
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
    }
}

fn export_metadata(owner_rg_id: i32) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id,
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
    }
}

fn install_session(sessions: &mut SessionTable, key: SessionKey, owner_rg_id: i32) {
    assert!(
        sessions.install_with_protocol(
            key,
            export_decision(),
            export_metadata(owner_rg_id),
            1_000_000,
            PROTO_TCP,
            0x10,
        ),
        "fixture install must succeed"
    );
    while !sessions.drain_deltas(256).is_empty() {}
}

/// #19223 RED->GREEN: fill `ExportBufferState` to cap (8192) for token T, run
/// `run_export_slice` with matching tombstones (plus a non-matching RG
/// tombstone), drain page 1 via `OwnerRgExportWait::wait_and_collect`, run a
/// second tick, and collect the terminal continuation page.
///
/// Assertions:
/// - `export_dropped == 0` throughout backpressure and retry
/// - both matching tombstones are delivered on the second tick in FIFO order,
///   alongside the surviving open (and without the non-matching RG tombstone)
/// - `OwnerRgExportWait::wait_and_collect` completes cleanly without false abort
#[test]
fn full_export_buffer_retains_tombstones_and_converges_without_false_drop_19223() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    let session_export_ack = handle.session_export_ack.clone();
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);

    let wait1 = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            EXPORT_BUFFER_CAP_ENTRIES,
            false,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
        )
        .expect("kick page 1");
    let (incarnation, token) = wait1.token();
    let export_buffer = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();

    let tomb1 = export_key(19_221);
    let tomb2 = export_key(19_222);
    let other_rg = export_key(19_229);
    let live_open = export_key(19_223);

    let mut sessions = SessionTable::new();
    install_session(&mut sessions, tomb1.clone(), 1);
    install_session(&mut sessions, tomb2.clone(), 1);
    install_session(&mut sessions, other_rg.clone(), 2);
    install_session(&mut sessions, live_open.clone(), 1);

    let forwarding = ForwardingState::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ha_state = BTreeMap::new();
    let results = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        0,
        &mut VecDeque::new(),
    );
    assert_eq!(results.export_window_sequences, vec![token]);

    // Terminal removals AFTER kick_epoch generate export tombstones.
    sessions.delete(&tomb1);
    sessions.delete(&other_rg);
    sessions.delete(&tomb2);
    while !sessions.drain_deltas(256).is_empty() {}

    // Fill the per-worker export buffer to cap (8192) for token T, matching
    // normal steady state during a multi-page export.
    for _ in 0..EXPORT_BUFFER_CAP_ENTRIES {
        export_buffer
            .push_export_open(token, SessionDeltaInfo::default())
            .expect("prefill fits up to cap");
    }

    let channel = RuntimeViewChannel::default();
    let shared_runtime = channel.reader();
    let shared_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
        Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let mut bindings: Vec<BindingWorker> = Vec::new();
    let binding_lookup = WorkerBindingLookup::default();
    let mut worker_export: Option<WorkerExportState> = None;
    let mut export_echo_scratch: Vec<(
        SessionKey,
        SessionDecision,
        SessionMetadata,
        SessionOrigin,
    )> = Vec::new();
    let mut shared_recycles: Vec<(u32, u64)> = Vec::new();
    let mut worker_lossless_wedged = false;
    let mut flush_deltas =
        |_: &mut SessionTable, _: &mut [BindingWorker], _: &mut bool, _: &[SessionDelta]| {};

    // Tick 1: adopt window and hit full export buffer on matching tombstones.
    let (skip1, _) = run_export_slice(
        &mut sessions,
        &mut bindings,
        &binding_lookup,
        &forwarding,
        &mut worker_export,
        results.export_window_sequences,
        results.export_owner_rgs,
        results.export_kick_epoch,
        &export_buffer,
        &mut export_echo_scratch,
        &mut shared_recycles,
        &shared_runtime,
        &shared_sessions,
        &shared_owner_rg_indexes,
        &session_export_ack,
        0,
        &mut flush_deltas,
        &mut worker_lossless_wedged,
    );
    assert!(!skip1, "binding-less export slice must not skip tick 1");
    assert!(
        worker_export.is_some(),
        "full buffer must pause the open export window instead of completing"
    );
    assert_eq!(
        session_export_ack.load(Ordering::Acquire),
        0,
        "paused window must not ack before tombstones and opens ship"
    );
    assert_eq!(
        export_buffer.export_dropped(),
        0,
        "#19223: backpressured tombstones are retained in tombstone_log and retried, never dropped"
    );

    // Control thread drains page 1 (all 8192 prefilled opens) while worker is paused.
    let (page1, more1) = wait1
        .wait_and_collect()
        .expect("#19223: page 1 must succeed without false tombstone-dropped abort");
    assert_eq!(page1.len(), EXPORT_BUFFER_CAP_ENTRIES);
    assert!(
        more1,
        "paused worker has not acked yet, so more pages remain"
    );
    assert_eq!(wait1.dropped_count(), 0);

    // Tick 2: export buffer now has room; retained tombstones ship in order,
    // then the open walk emits the surviving session and acks the window.
    let (skip2, _) = run_export_slice(
        &mut sessions,
        &mut bindings,
        &binding_lookup,
        &forwarding,
        &mut worker_export,
        Vec::new(),
        Vec::new(),
        None,
        &export_buffer,
        &mut export_echo_scratch,
        &mut shared_recycles,
        &shared_runtime,
        &shared_sessions,
        &shared_owner_rg_indexes,
        &session_export_ack,
        0,
        &mut flush_deltas,
        &mut worker_lossless_wedged,
    );
    assert!(!skip2, "binding-less export slice must not skip tick 2");
    assert!(
        worker_export.is_none(),
        "second tick must complete and clear the export window"
    );
    assert_eq!(
        session_export_ack.load(Ordering::Acquire),
        token,
        "completed window must publish its sequence ACK"
    );
    assert_eq!(
        export_buffer.export_dropped(),
        0,
        "no drops occurred across backpressure and retry"
    );

    // Continuation page drains the retried tombstones + surviving open and finishes.
    let wait2 = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            EXPORT_BUFFER_CAP_ENTRIES,
            true,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            incarnation,
            token,
        )
        .expect("kick continuation page");
    let (page2, more2) = wait2
        .wait_and_collect()
        .expect("#19223: terminal continuation page must succeed");
    assert!(!more2, "terminal page must report more=false");
    assert_eq!(wait2.dropped_count(), 0);

    let events: Vec<(&str, u16)> = page2
        .iter()
        .map(|d| (d.event.as_str(), d.src_port))
        .collect();
    assert_eq!(
        events,
        vec![
            ("close", tomb1.src_port),
            ("close", tomb2.src_port),
            ("open", live_open.src_port),
        ],
        "#19223: retained matching tombstones must be delivered in exact FIFO order before opens, and non-matching RG tombstones must not leak"
    );
}

/// #19223 positive control: genuine tombstone-log overflow past
/// `MAX_TOMBSTONES_FOR_EXPORT` (`note_export_tombstone_drops`) must STILL
/// increment `export_dropped` and cause `OwnerRgExportWait::wait_and_collect`
/// to fail loudly and clear the window.
#[test]
fn tombstone_harvest_overflow_still_aborts_export_window_19223() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    let session_export_ack = handle.session_export_ack.clone();
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);

    let wait = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            EXPORT_BUFFER_CAP_ENTRIES,
            false,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
        )
        .expect("kick export");
    let (_, token) = wait.token();
    let export_buffer = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();

    let mut sessions = SessionTable::new();
    // Install MAX_TOMBSTONES_FOR_EXPORT + 1 sessions BEFORE kick so every
    // subsequent terminal removal belongs to this export window.
    for i in 0..=crate::session::MAX_TOMBSTONES_FOR_EXPORT {
        install_session(&mut sessions, export_key(10_000 + i as u16), 1);
    }
    let forwarding = ForwardingState::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ha_state = BTreeMap::new();
    let results = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        0,
        &mut VecDeque::new(),
    );
    assert_eq!(results.export_window_sequences, vec![token]);

    // Exceed MAX_TOMBSTONES_FOR_EXPORT by 1 so tombstone_log genuinely drops one.
    for i in 0..=crate::session::MAX_TOMBSTONES_FOR_EXPORT {
        let key = export_key(10_000 + i as u16);
        sessions.delete(&key);
        let _ = sessions.drain_deltas(8);
    }

    let channel = RuntimeViewChannel::default();
    let shared_runtime = channel.reader();
    let shared_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
        Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let mut bindings: Vec<BindingWorker> = Vec::new();
    let binding_lookup = WorkerBindingLookup::default();
    let mut worker_export: Option<WorkerExportState> = None;
    let mut export_echo_scratch = Vec::new();
    let mut shared_recycles = Vec::new();
    let mut worker_lossless_wedged = false;
    let mut flush_deltas =
        |_: &mut SessionTable, _: &mut [BindingWorker], _: &mut bool, _: &[SessionDelta]| {};

    let (skip, _) = run_export_slice(
        &mut sessions,
        &mut bindings,
        &binding_lookup,
        &forwarding,
        &mut worker_export,
        results.export_window_sequences,
        results.export_owner_rgs,
        results.export_kick_epoch,
        &export_buffer,
        &mut export_echo_scratch,
        &mut shared_recycles,
        &shared_runtime,
        &shared_sessions,
        &shared_owner_rg_indexes,
        &session_export_ack,
        0,
        &mut flush_deltas,
        &mut worker_lossless_wedged,
    );
    assert!(!skip);
    assert_eq!(
        export_buffer.export_dropped(),
        1,
        "genuine tombstone_log overflow must transfer into export_dropped"
    );

    let err = wait
        .wait_and_collect()
        .expect_err("genuine tombstone overflow must abort wait_and_collect");
    assert!(
        err.contains("tombstone dropped for seq="),
        "unexpected error: {err}"
    );
    assert_eq!(wait.dropped_count(), 1);

    // Abort must also clear the open window so a fresh re-drive is not refused BUSY.
    let retry_wait = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            EXPORT_BUFFER_CAP_ENTRIES,
            false,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
        )
        .expect("window must be cleared after genuine tombstone-drop abort");
    assert_ne!(retry_wait.token().1, token);
}
