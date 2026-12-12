// #19224: a failed, abandoned, or idle-expired owner-RG export window must be
// cancelled on workers so they immediately release buffered entries and
// `tombstone_log`, stop full-buffer retry churn, preserve incremental deletes,
// and unblock `#2442` `LossResync` without waiting for a future export kick.

use super::*;
use crate::afxdp::coordinator::WorkerRuntimeRecord;
use crate::afxdp::worker_runtime::WorkerRuntimeAtomics;
use crate::nat::NatDecision;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};

fn test_worker_handle_19224(commands: Arc<crate::afxdp::WorkerCommandQueue>) -> WorkerHandle {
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

fn key_19224(src_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 192, 24, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 24)),
        src_port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn decision_19224() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 24, 1))),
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

fn metadata_19224(owner_rg_id: i32) -> SessionMetadata {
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

fn install_19224(sessions: &mut SessionTable, key: SessionKey, owner_rg_id: i32) {
    assert!(
        sessions.install_with_protocol(
            key,
            decision_19224(),
            metadata_19224(owner_rg_id),
            1_000_000,
            PROTO_TCP,
            0x10,
        ),
        "fixture install must succeed"
    );
    while !sessions.drain_deltas(256).is_empty() {}
}

struct WorkerSliceFixture {
    forwarding: ForwardingState,
    channel: RuntimeViewChannel,
    shared_sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: SharedSessionOwnerRgIndexes,
    bindings: Vec<BindingWorker>,
    binding_lookup: WorkerBindingLookup,
    worker_export: Option<WorkerExportState>,
    export_echo_scratch: Vec<(SessionKey, SessionDecision, SessionMetadata, SessionOrigin)>,
    shared_recycles: Vec<(u32, u64)>,
    worker_lossless_wedged: bool,
    last_delete_drop_epoch: u64,
    delete_drop_sweep: crate::afxdp::session_glue::DeleteDropSweep,
    install_table_purge: crate::afxdp::session_glue::InstallTablePurge,
}

impl WorkerSliceFixture {
    fn new() -> Self {
        Self {
            forwarding: ForwardingState::default(),
            channel: RuntimeViewChannel::default(),
            shared_sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            shared_nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
            bindings: Vec::new(),
            binding_lookup: WorkerBindingLookup::default(),
            worker_export: None,
            export_echo_scratch: Vec::new(),
            shared_recycles: Vec::new(),
            worker_lossless_wedged: false,
            last_delete_drop_epoch: 0,
            delete_drop_sweep: crate::afxdp::session_glue::DeleteDropSweep::default(),
            install_table_purge: crate::afxdp::session_glue::InstallTablePurge::default(),
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn tick_export_at(
        &mut self,
        sessions: &mut SessionTable,
        window_sequences: Vec<u64>,
        owner_rgs: Vec<i32>,
        kick_epoch: Option<u64>,
        export_buffer: &crate::afxdp::binding_state::ExportBufferState,
        session_export_ack: &Arc<AtomicU64>,
        now_ns_override: Option<u64>,
        flushed: &mut Vec<(SessionDeltaKind, u16)>,
    ) -> (bool, bool) {
        let shared_runtime = self.channel.reader();
        let mut flush_deltas = |_: &mut SessionTable,
                                _: &mut [BindingWorker],
                                _: &mut bool,
                                deltas: &[SessionDelta]| {
            for delta in deltas {
                flushed.push((delta.kind, delta.key.src_port));
            }
        };
        export_slice::run_export_slice_at(
            sessions,
            &mut self.bindings,
            &self.binding_lookup,
            &self.forwarding,
            &mut self.worker_export,
            window_sequences,
            owner_rgs,
            kick_epoch,
            export_buffer,
            &mut self.export_echo_scratch,
            &mut self.shared_recycles,
            &shared_runtime,
            &self.shared_sessions,
            &self.shared_owner_rg_indexes,
            session_export_ack,
            0,
            &mut flush_deltas,
            &mut self.worker_lossless_wedged,
            now_ns_override,
        )
    }

    fn tick_delta_recovery(
        &mut self,
        sessions: &mut SessionTable,
        loop_now_ns: u64,
        flushed: &mut Vec<(SessionDeltaKind, u16)>,
    ) -> bool {
        let shared_runtime = self.channel.reader();
        let mut flush_deltas = |_: &mut SessionTable,
                                _: &mut [BindingWorker],
                                _: &mut bool,
                                deltas: &[SessionDelta]| {
            for delta in deltas {
                flushed.push((delta.kind, delta.key.src_port));
            }
        };
        delta_recovery::run_delta_recovery(
            sessions,
            &mut self.bindings,
            &self.binding_lookup,
            &self.forwarding,
            0,
            0,
            loop_now_ns,
            -1,
            -1,
            &[],
            self.worker_export.is_none(),
            SteeringMap::unshared_for_test(-1),
            &self.shared_sessions,
            &self.shared_nat_sessions,
            &self.shared_forward_wire_sessions,
            &self.shared_owner_rg_indexes,
            &mut self.last_delete_drop_epoch,
            &mut self.delete_drop_sweep,
            &mut self.install_table_purge,
            &mut self.shared_recycles,
            &shared_runtime,
            &mut self.worker_lossless_wedged,
            &mut flush_deltas,
        )
    }
}

/// #19224 RED->GREEN: abandoning an open multi-page export window must cancel
/// the worker's `worker_export`, free all 8192 buffered entries immediately,
/// discard `tombstone_log` without polluting `export_dropped`, flush queued
/// incremental `Close` deltas without dropping them, and unblock `#2442`
/// `LossResync` (including `#19225` owed incremental resyncs) without waiting
/// for a future export kick.
#[test]
fn abandon_owner_rg_export_cancels_worker_frees_buffer_and_unblocks_loss_resync_19224() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle_19224(commands.clone());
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
        .expect("kick page 1");
    let (incarnation, token) = wait.token();
    let export_buffer = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();

    let live_key = key_19224(19_224);
    let closed_before_abandon = key_19224(19_225);
    let closed_at_abandon = key_19224(19_226);

    let mut sessions = SessionTable::new();
    install_19224(&mut sessions, live_key.clone(), 1);
    install_19224(&mut sessions, closed_before_abandon.clone(), 1);
    install_19224(&mut sessions, closed_at_abandon.clone(), 1);

    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ha_state = BTreeMap::new();
    let mut fx = WorkerSliceFixture::new();
    let results = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &fx.forwarding,
        &ha_state,
        &dynamic_neighbors,
        0,
        &mut VecDeque::new(),
    );
    assert_eq!(results.export_window_sequences, vec![token]);

    // Prefill the export buffer to cap (8192) and record a tombstone so the
    // adopted window pauses on a full buffer.
    for _ in 0..EXPORT_BUFFER_CAP_ENTRIES {
        export_buffer
            .push_export_open(token, SessionDeltaInfo::default())
            .expect("prefill fits");
    }
    sessions.delete(&closed_before_abandon);
    while !sessions.drain_deltas(256).is_empty() {}

    let mut flushed = Vec::new();
    let (skip1, _) = fx.tick_export_at(
        &mut sessions,
        results.export_window_sequences,
        results.export_owner_rgs,
        results.export_kick_epoch,
        &export_buffer,
        &session_export_ack,
        None,
        &mut flushed,
    );
    assert!(!skip1);
    assert!(
        fx.worker_export.is_some(),
        "premise: full buffer keeps worker_export active"
    );

    // Arm LossResync (e.g. #2442 / #19225 incremental stall): while the live
    // export window is active, run_delta_recovery defers LossResync.
    sessions.set_delta_loss();
    assert!(!fx.tick_delta_recovery(&mut sessions, monotonic_nanos(), &mut flushed));
    assert!(
        sessions.delta_loss_pending(),
        "premise: active worker_export suppresses LossResync"
    );

    // Queue an incremental Close delta right before abandonment — cancelling
    // the export window must NEVER silently drop incremental deletes.
    sessions.delete_with_control_close(&closed_at_abandon, 0);
    assert!(
        sessions.has_pending_deltas(),
        "premise: delete_with_control_close queued an incremental Close delta"
    );

    // Coordinator abandons the open window (e.g. Go aborted on gen change).
    let cleared = coordinator
        .abandon_owner_rg_export(
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            incarnation,
            token,
            0,
        )
        .expect("abandon must succeed");
    assert!(cleared, "abandon must close the matching open window");
    assert!(
        export_buffer.is_cancelled(token),
        "#19224: abandon must mark the worker export buffer cancelled"
    );
    assert_eq!(
        export_buffer.pending_len(),
        0,
        "#19224: abandon must immediately release all 8192 buffered entries"
    );
    assert_eq!(export_buffer.export_dropped(), 0);

    // Next worker tick: worker_export clears immediately, tombstones are
    // discarded, and the queued incremental Close delta flushes on the SAME
    // tick (never silently dropped).
    flushed.clear();
    let (skip2, did_work2) = fx.tick_export_at(
        &mut sessions,
        Vec::new(),
        Vec::new(),
        None,
        &export_buffer,
        &session_export_ack,
        None,
        &mut flushed,
    );
    assert!(!skip2);
    assert!(
        did_work2,
        "#19224: cancellation must mark did_work so the loop runs delta recovery without sleeping"
    );
    assert!(
        fx.worker_export.is_none(),
        "#19224: abandoned export window must be cleared on the worker"
    );
    assert_eq!(
        session_export_ack.load(Ordering::Acquire),
        0,
        "cancelled export window must not publish a completion ACK"
    );
    assert_eq!(
        export_buffer.export_dropped(),
        0,
        "cancelled export window must not pollute export_dropped"
    );
    assert!(
        flushed.contains(&(SessionDeltaKind::Close, closed_at_abandon.src_port)),
        "#19224: cancelling an export window must still flush queued incremental Close deltas, got {flushed:?}"
    );

    // Verify tombstones were discarded (a fresh take sees nothing).
    let mut leftover_tombstones = 0usize;
    assert!(sessions.take_tombstones_for_export(u64::MAX, &[1], |_| {
        leftover_tombstones += 1;
        true
    }));
    assert_eq!(
        leftover_tombstones, 0,
        "#19224: cancelling worker_export must discard accumulated tombstones"
    );

    // Next delta-recovery pass: LossResync is immediately unblocked and
    // re-exports the surviving owned session without waiting for a new kick.
    flushed.clear();
    assert!(!fx.tick_delta_recovery(&mut sessions, monotonic_nanos(), &mut flushed));
    assert!(
        !sessions.delta_loss_pending(),
        "#19224: LossResync must execute once worker_export is cancelled"
    );
    assert!(
        flushed.contains(&(SessionDeltaKind::Open, live_key.src_port)),
        "#19224: unblocked LossResync must re-emit surviving owned session, got {flushed:?}"
    );
}

/// #19224: client-window abandon cancels window 1 cleanly; a subsequent fresh
/// kick (window 2) adopts and completes without contamination, and a late
/// duplicate abandon of window 1 does not disturb window 2.
#[test]
fn abandon_by_client_window_and_sequential_window_isolation_19224() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle_19224(commands.clone());
    let session_export_ack = handle.session_export_ack.clone();
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);

    let wait1 = coordinator
        .kick_owner_rg_export_v2_client(
            &[1],
            EXPORT_BUFFER_CAP_ENTRIES,
            false,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
            0x19224_01,
        )
        .expect("kick window 1");
    let (inc1, seq1) = wait1.token();
    let export_buffer = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();

    let mut sessions = SessionTable::new();
    let live = key_19224(21_001);
    install_19224(&mut sessions, live.clone(), 1);

    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ha_state = BTreeMap::new();
    let mut fx = WorkerSliceFixture::new();
    let res1 = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &fx.forwarding,
        &ha_state,
        &dynamic_neighbors,
        0,
        &mut VecDeque::new(),
    );
    for _ in 0..EXPORT_BUFFER_CAP_ENTRIES {
        export_buffer
            .push_export_open(seq1, SessionDeltaInfo::default())
            .expect("prefill fits");
    }
    let mut flushed = Vec::new();
    let _ = fx.tick_export_at(
        &mut sessions,
        res1.export_window_sequences,
        res1.export_owner_rgs,
        res1.export_kick_epoch,
        &export_buffer,
        &session_export_ack,
        None,
        &mut flushed,
    );
    assert!(fx.worker_export.is_some());

    // Abandon by client_window only (lost page-1 response shape).
    assert!(
        coordinator
            .abandon_owner_rg_export(
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                0,
                0,
                0x19224_01,
            )
            .expect("abandon by client_window")
    );
    let _ = fx.tick_export_at(
        &mut sessions,
        Vec::new(),
        Vec::new(),
        None,
        &export_buffer,
        &session_export_ack,
        None,
        &mut flushed,
    );
    assert!(fx.worker_export.is_none());
    assert_eq!(export_buffer.pending_len(), 0);

    // Kick window 2.
    let wait2 = coordinator
        .kick_owner_rg_export_v2_client(
            &[1],
            EXPORT_BUFFER_CAP_ENTRIES,
            false,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
            0x19224_02,
        )
        .expect("kick window 2");
    let (_, seq2) = wait2.token();
    assert!(seq2 > seq1);

    // Late duplicate abandon of window 1 must NOT disturb window 2.
    assert!(
        !coordinator
            .abandon_owner_rg_export(
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                inc1,
                seq1,
                0x19224_01,
            )
            .expect("late abandon is Ok(false)")
    );
    assert!(!export_buffer.is_cancelled(seq2));

    let res2 = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &fx.forwarding,
        &ha_state,
        &dynamic_neighbors,
        0,
        &mut VecDeque::new(),
    );
    let _ = fx.tick_export_at(
        &mut sessions,
        res2.export_window_sequences,
        res2.export_owner_rgs,
        res2.export_kick_epoch,
        &export_buffer,
        &session_export_ack,
        None,
        &mut flushed,
    );
    assert!(fx.worker_export.is_none(), "window 2 must complete");
    assert_eq!(session_export_ack.load(Ordering::Acquire), seq2);

    let (page, more) = wait2.wait_and_collect().expect("window 2 collect");
    assert!(!more);
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].src_port, live.src_port);
    assert_eq!(export_buffer.export_dropped(), 0);
}

/// #19224: coordinator failure paths (tombstone-drop abort, shed dead worker,
/// partial-worker command-queue refusal, and concurrent abandon during
/// `wait_and_collect`) must all cancel worker buffers so no worker stays
/// orphaned on a dead window.
#[test]
fn coordinator_failure_paths_cancel_worker_export_19224() {
    // --- Sub-case A: partial-worker command-queue refusal cancels already-queued worker ---
    {
        let mut coordinator = Coordinator::new();
        let cmds0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let cmds1 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        // Fill worker 1's queue to cap so kick fails after queueing worker 0.
        {
            let mut q1 = cmds1.lock().expect("q1");
            for seq in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
                q1.push_back(WorkerCommand::ExportOwnerRGSessions {
                    sequence: 900_000 + seq as u64,
                    owner_rgs: vec![1],
                });
            }
        }
        let h0 = test_worker_handle_19224(cmds0.clone());
        let ack0 = h0.session_export_ack.clone();
        let h1 = test_worker_handle_19224(cmds1);
        coordinator
            .workers
            .register(0, WorkerRuntimeRecord::for_test(h0), None);
        coordinator
            .workers
            .register(1, WorkerRuntimeRecord::for_test(h1), None);

        let err = coordinator
            .kick_owner_rg_export_unpaged(&[1], 64)
            .err()
            .expect("partial queue refusal must return Err");
        assert!(err.contains("worker queue full"), "{err}");

        let buf0 = coordinator
            .workers
            .records()
            .get(&0)
            .expect("worker 0")
            .export_buffer
            .clone();
        let seq = coordinator.sessions.export_seq.load(Ordering::Relaxed);
        assert!(
            buf0.is_cancelled(seq),
            "#19224: partial queue refusal must cancel seq on already-queued worker 0"
        );

        // When worker 0 later drains the queued command, it must NOT adopt it.
        let mut sessions = SessionTable::new();
        install_19224(&mut sessions, key_19224(22_001), 1);
        let mut fx = WorkerSliceFixture::new();
        let res = apply_worker_commands(
            &cmds0,
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &fx.forwarding,
            &BTreeMap::new(),
            &Arc::new(ShardedNeighborMap::new()),
            0,
            &mut VecDeque::new(),
        );
        assert_eq!(res.export_window_sequences, vec![seq]);
        let mut flushed = Vec::new();
        let _ = fx.tick_export_at(
            &mut sessions,
            res.export_window_sequences,
            res.export_owner_rgs,
            res.export_kick_epoch,
            &buf0,
            &ack0,
            None,
            &mut flushed,
        );
        assert!(
            fx.worker_export.is_none(),
            "#19224: worker 0 must refuse to adopt an already-cancelled queued export"
        );
        assert_eq!(buf0.pending_len(), 0);
        assert_eq!(ack0.load(Ordering::Acquire), 0);
    }

    // --- Sub-case B: wait_and_collect tombstone-drop abort cancels worker buffer ---
    {
        let mut coordinator = Coordinator::new();
        let cmds = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let handle = test_worker_handle_19224(cmds.clone());
        let ack = handle.session_export_ack.clone();
        coordinator
            .workers
            .register(0, WorkerRuntimeRecord::for_test(handle), None);

        let wait = coordinator
            .kick_owner_rg_export_unpaged(&[1], 64)
            .expect("kick");
        let (_, seq) = wait.token();
        let buf = coordinator
            .workers
            .records()
            .get(&0)
            .expect("worker 0")
            .export_buffer
            .clone();
        buf.push_export_open(seq, SessionDeltaInfo::default())
            .expect("fits");
        buf.note_export_tombstone_drops(1);

        let err = wait
            .wait_and_collect()
            .expect_err("tombstone drop must abort");
        assert!(err.contains("tombstone dropped"), "{err}");
        assert!(
            buf.is_cancelled(seq),
            "#19224: tombstone-drop abort must cancel worker buffer"
        );
        assert_eq!(buf.pending_len(), 0);
        assert_eq!(ack.load(Ordering::Acquire), 0);
    }

    // --- Sub-case C: wait_and_collect aborts promptly when abandoned concurrently ---
    {
        let mut coordinator = Coordinator::new();
        let cmds = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let handle = test_worker_handle_19224(cmds);
        coordinator
            .workers
            .register(0, WorkerRuntimeRecord::for_test(handle), None);

        let wait = coordinator
            .kick_owner_rg_export_v2(
                &[1],
                64,
                false,
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                0,
                0,
            )
            .expect("kick");
        let (inc, seq) = wait.token();
        assert!(
            coordinator
                .abandon_owner_rg_export(
                    crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                    inc,
                    seq,
                    0,
                )
                .expect("abandon")
        );

        let start = std::time::Instant::now();
        let err = wait
            .wait_and_collect()
            .expect_err("abandoned wait must fail promptly");
        assert!(err.contains("cancelled"), "{err}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "#19224: abandoned wait must not burn the 15s ack timeout (took {:?})",
            start.elapsed()
        );
    }

    // --- Sub-case D: shed > 0 cancels surviving workers' export buffers ---
    {
        let mut coordinator = Coordinator::new();
        let cmds0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let cmds1 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let h0 = test_worker_handle_19224(cmds0);
        let h1 = test_worker_handle_19224(cmds1);
        let rec0 = WorkerRuntimeRecord::for_test(h0);
        // Mark worker 0 dead so it is shed at kick time while worker 1 accepts.
        rec0.handle
            .runtime_atomics
            .dead
            .store(true, Ordering::Relaxed);
        coordinator.workers.register(0, rec0, None);
        coordinator
            .workers
            .register(1, WorkerRuntimeRecord::for_test(h1), None);

        let wait = coordinator
            .kick_owner_rg_export_unpaged(&[1], 64)
            .expect("kick with 1 dead + 1 live worker");
        let (_, seq) = wait.token();
        let buf1 = coordinator
            .workers
            .records()
            .get(&1)
            .expect("worker 1")
            .export_buffer
            .clone();

        let err = wait
            .wait_and_collect()
            .expect_err("shed worker must fail closed");
        assert!(err.contains("dead worker(s) shed"), "{err}");
        assert!(
            buf1.is_cancelled(seq),
            "#19224: shed failure must cancel surviving worker 1's buffer"
        );
    }
}

/// #19224: when the Go client vanishes mid-window without sending
/// `abandon_owner_rg_export` AND no later kick arrives (e.g. peer stays down),
/// a worker self-expires after `EXPORT_WINDOW_IDLE_EXPIRY_NS` (while healthy
/// page refreshes extend the window indefinitely), releasing buffered entries,
/// discarding tombstones, unblocking `LossResync`, and refusing late
/// continuations.
#[test]
fn idle_expired_export_window_self_cancels_on_worker_without_new_kick_19224() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle_19224(commands.clone());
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

    let t0 = 1_000_000_000_000u64;
    coordinator.sessions.open_export_set_since_for_test(t0);

    let live_key = key_19224(23_001);
    let dead_key = key_19224(23_002);
    let mut sessions = SessionTable::new();
    install_19224(&mut sessions, live_key.clone(), 1);
    install_19224(&mut sessions, dead_key.clone(), 1);

    let mut fx = WorkerSliceFixture::new();
    let res = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &fx.forwarding,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        0,
        &mut VecDeque::new(),
    );
    for _ in 0..EXPORT_BUFFER_CAP_ENTRIES {
        export_buffer
            .push_export_open(token, SessionDeltaInfo::default())
            .expect("prefill fits");
    }
    sessions.delete(&dead_key);
    while !sessions.drain_deltas(256).is_empty() {}
    sessions.set_delta_loss();

    // Adopt at t0: buffer full, window stays active.
    let mut flushed = Vec::new();
    let _ = fx.tick_export_at(
        &mut sessions,
        res.export_window_sequences,
        res.export_owner_rgs,
        res.export_kick_epoch,
        &export_buffer,
        &session_export_ack,
        Some(t0),
        &mut flushed,
    );
    assert!(fx.worker_export.is_some());

    // At t0 + 30s (< 60s): still active.
    let t_half = t0 + crate::afxdp::coordinator::EXPORT_WINDOW_IDLE_EXPIRY_NS / 2;
    let _ = fx.tick_export_at(
        &mut sessions,
        Vec::new(),
        Vec::new(),
        None,
        &export_buffer,
        &session_export_ack,
        Some(t_half),
        &mut flushed,
    );
    assert!(fx.worker_export.is_some(), "half-expiry must stay active");

    // Coordinator refreshes activity at t0 + 30s (healthy multi-page progress):
    // at t0 + 70s (70s past adopt, 40s past refresh), window MUST STILL be live.
    export_buffer.note_window_activity(t_half);
    let t_after_refresh =
        t0 + crate::afxdp::coordinator::EXPORT_WINDOW_IDLE_EXPIRY_NS + 10_000_000_000;
    let _ = fx.tick_export_at(
        &mut sessions,
        Vec::new(),
        Vec::new(),
        None,
        &export_buffer,
        &session_export_ack,
        Some(t_after_refresh),
        &mut flushed,
    );
    assert!(
        fx.worker_export.is_some(),
        "healthy coordinator page refresh must keep a >60s multi-page export alive"
    );

    // At t_half + 60s (60s idle since last coordinator activity): worker MUST
    // self-expire without any new kick arriving.
    let t_expired = t_half + crate::afxdp::coordinator::EXPORT_WINDOW_IDLE_EXPIRY_NS;
    let (_, did_work) = fx.tick_export_at(
        &mut sessions,
        Vec::new(),
        Vec::new(),
        None,
        &export_buffer,
        &session_export_ack,
        Some(t_expired),
        &mut flushed,
    );
    assert!(did_work);
    assert!(
        fx.worker_export.is_none(),
        "#19224: worker must self-expire an un-abandoned idle window"
    );
    assert!(export_buffer.is_cancelled(token));
    assert_eq!(export_buffer.pending_len(), 0);
    assert_eq!(export_buffer.export_dropped(), 0);

    // LossResync runs immediately now that worker_export is None.
    flushed.clear();
    assert!(!fx.tick_delta_recovery(&mut sessions, t_expired, &mut flushed));
    assert!(!sessions.delta_loss_pending());
    assert!(flushed.contains(&(SessionDeltaKind::Open, live_key.src_port)));

    // A late continuation arriving after worker self-expiry must fail closed
    // (either coordinator idle expiry or cancelled buffer).
    let late = coordinator.kick_owner_rg_export_v2(
        &[1],
        EXPORT_BUFFER_CAP_ENTRIES,
        true,
        crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
        incarnation,
        token,
    );
    match late {
        Err(err) => assert!(err.contains("no open window"), "{err}"),
        Ok(late_wait) => {
            let err = late_wait
                .wait_and_collect()
                .expect_err("late continuation after worker expiry must fail closed");
            assert!(err.contains("cancelled"), "{err}");
        }
    }
}

/// #19224: full-buffer ticks skip tombstone conversion/scan cleanly, and once
/// room opens, tombstone drain is bounded by `EXPORT_SLICE_EMITS` (256) per
/// tick rather than converting up to 8192 tombstones in one unbudgeted burst.
#[test]
fn full_export_buffer_skips_tombstone_probe_and_budgets_tombstone_drain_19224() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle_19224(commands.clone());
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

    let total_tombstones = slice_pacing::EXPORT_SLICE_EMITS + 50;
    let other_rg_key = key_19224(29_999);
    let mut sessions = SessionTable::new();
    install_19224(&mut sessions, other_rg_key.clone(), 2);
    for i in 0..total_tombstones {
        install_19224(&mut sessions, key_19224(30_000 + i as u16), 1);
    }
    let live_key = key_19224(40_000);
    install_19224(&mut sessions, live_key.clone(), 1);

    let mut fx = WorkerSliceFixture::new();
    let res = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &fx.forwarding,
        &BTreeMap::new(),
        &Arc::new(ShardedNeighborMap::new()),
        0,
        &mut VecDeque::new(),
    );
    // Place the non-matching RG 2 tombstone at the FRONT of `tombstone_log`:
    // if `take_tombstones_for_export` ran on a full-buffer tick, it would pop
    // `other_rg_key` and shrink `tombstone_log_len()` by 1.
    sessions.delete(&other_rg_key);
    for i in 0..total_tombstones {
        sessions.delete(&key_19224(30_000 + i as u16));
        let _ = sessions.drain_deltas(8);
    }
    while !sessions.drain_deltas(256).is_empty() {}
    assert_eq!(
        sessions.tombstone_log_len(),
        total_tombstones + 1,
        "premise: leading non-matching tombstone + 306 matching tombstones queued"
    );

    // Fill export buffer to cap (8192).
    for _ in 0..EXPORT_BUFFER_CAP_ENTRIES {
        export_buffer
            .push_export_open(token, SessionDeltaInfo::default())
            .expect("prefill fits");
    }

    // Tick 1: buffer full -> `is_full()` short-circuits BEFORE entering
    // `take_tombstones_for_export`, so even the leading non-matching RG 2
    // tombstone stays untouched in `tombstone_log`.
    let mut flushed = Vec::new();
    let (skip1, did_work1) = fx.tick_export_at(
        &mut sessions,
        res.export_window_sequences,
        res.export_owner_rgs,
        res.export_kick_epoch,
        &export_buffer,
        &session_export_ack,
        None,
        &mut flushed,
    );
    assert!(!skip1);
    assert!(
        !did_work1,
        "full-buffer pause must report no slice progress"
    );
    assert!(fx.worker_export.is_some());
    assert_eq!(export_buffer.export_dropped(), 0);
    assert_eq!(export_buffer.pending_len(), EXPORT_BUFFER_CAP_ENTRIES);
    assert_eq!(
        sessions.tombstone_log_len(),
        total_tombstones + 1,
        "#19224: full-buffer short-circuit must skip take_tombstones_for_export completely (leading non-matching tombstone untouched)"
    );

    // Control drains page 1, freeing all 8192 slots.
    let (page1, more1) = wait1.wait_and_collect().expect("page 1");
    assert_eq!(page1.len(), EXPORT_BUFFER_CAP_ENTRIES);
    assert!(more1);
    assert_eq!(export_buffer.pending_len(), 0);

    // Tick 2: leading RG 2 tombstone is popped/discarded in O(1), and matching
    // tombstone drain is paced to <= EXPORT_SLICE_EMITS (256), leaving the
    // remaining 50 tombstones queued in `VecDeque` for tick 3.
    let (skip2, did_work2) = fx.tick_export_at(
        &mut sessions,
        Vec::new(),
        Vec::new(),
        None,
        &export_buffer,
        &session_export_ack,
        None,
        &mut flushed,
    );
    assert!(!skip2);
    assert!(did_work2, "tombstone slice emission must mark did_work");
    assert!(
        fx.worker_export.is_some(),
        "remaining 50 tombstones + live open must pause for next tick"
    );
    assert_eq!(
        export_buffer.pending_len(),
        slice_pacing::EXPORT_SLICE_EMITS,
        "#19224: tombstone drain must be bounded by EXPORT_SLICE_EMITS per tick"
    );
    assert_eq!(
        sessions.tombstone_log_len(),
        50,
        "#19224: VecDeque::pop_front must leave exactly 50 matching tombstones queued"
    );

    // Tick 3: ships the remaining 50 tombstones + 1 live open and completes.
    let (skip3, did_work3) = fx.tick_export_at(
        &mut sessions,
        Vec::new(),
        Vec::new(),
        None,
        &export_buffer,
        &session_export_ack,
        None,
        &mut flushed,
    );
    assert!(!skip3);
    assert!(did_work3);
    assert!(fx.worker_export.is_none());
    assert_eq!(sessions.tombstone_log_len(), 0);
    assert_eq!(session_export_ack.load(Ordering::Acquire), token);

    let wait2 = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            EXPORT_BUFFER_CAP_ENTRIES,
            true,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            incarnation,
            token,
        )
        .expect("kick page 2");
    let (page2, more2) = wait2.wait_and_collect().expect("page 2");
    assert!(!more2);
    assert_eq!(page2.len(), total_tombstones + 1);
    for (idx, delta) in page2[..total_tombstones].iter().enumerate() {
        assert_eq!(delta.event, "close");
        assert_eq!(delta.src_port, 30_000 + idx as u16);
    }
    assert_eq!(page2[total_tombstones].event, "open");
    assert_eq!(page2[total_tombstones].src_port, live_key.src_port);
}

/// #19224 (R1 CRITICAL TOCTOU): when all workers have already acked (`done ==
/// true`) with undrained remainder entries buffered, a concurrent
/// `cancel_window` purging those entries MUST fail `wait_and_collect` closed
/// (`Err`) and NEVER return a truncated terminal `Ok((_, false))`.
#[test]
fn terminal_probe_fails_closed_on_concurrent_cancel_when_done_19224() {
    let mut coordinator = Coordinator::new();
    let cmds0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let cmds1 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let h0 = test_worker_handle_19224(cmds0);
    let h1 = test_worker_handle_19224(cmds1);
    let ack0 = h0.session_export_ack.clone();
    let ack1 = h1.session_export_ack.clone();
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(h0), None);
    coordinator
        .workers
        .register(1, WorkerRuntimeRecord::for_test(h1), None);

    let wait1 = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            3,
            false,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
        )
        .expect("kick page 1");
    let (inc, seq) = wait1.token();
    let buf0 = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();
    let buf1 = coordinator
        .workers
        .records()
        .get(&1)
        .expect("worker 1")
        .export_buffer
        .clone();

    for _ in 0..5 {
        buf0.push_export_open(seq, SessionDeltaInfo::default())
            .expect("fits");
    }
    for _ in 0..2 {
        buf1.push_export_open(seq, SessionDeltaInfo::default())
            .expect("fits");
    }
    // Both workers finished exporting and published their completion ACKs.
    ack0.store(seq, Ordering::Release);
    ack1.store(seq, Ordering::Release);

    let (page1, more1) = wait1.wait_and_collect().expect("page 1");
    assert_eq!(page1.len(), 3);
    assert!(more1, "4 remainder entries still buffered");

    // Acquire continuation wait2 while `done == true` and 4 entries remain.
    let wait2 = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            16,
            true,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            inc,
            seq,
        )
        .expect("kick page 2");

    // Concurrent cancel purges the 4 undrained entries while `done == true`.
    assert!(
        coordinator
            .abandon_owner_rg_export(
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                inc,
                seq,
                0,
            )
            .expect("abandon")
    );
    assert_eq!(buf0.pending_len(), 0);
    assert_eq!(buf1.pending_len(), 0);
    assert_eq!(
        buf0.probe_pending_export_for(seq),
        crate::afxdp::binding_state::PendingExportProbe::Cancelled
    );
    assert_eq!(
        buf1.probe_pending_export_for(seq),
        crate::afxdp::binding_state::PendingExportProbe::Cancelled
    );

    // Must fail closed, NEVER publish a silently truncated terminal page.
    let err = wait2.wait_and_collect().expect_err(
        "#19224: cancelled remainder with done==true must fail closed, never Ok((_, false))",
    );
    assert!(err.contains("cancelled"), "unexpected error: {err}");
}

/// #19224 (R1 MAJOR): deterministic synthetic-clock verification of
/// `SessionManager`:
/// 1) mismatched continuation tokens do NOT extend `since_ns`;
/// 2) `open_export_busy` and `open_export_adopt` cancel worker buffers on
///    coordinator idle expiry (without host-uptime dependence);
/// 3) worker-side self-expiry (`any_buffer_cancelled`) unblocks
///    `open_export_busy` and `open_export_adopt` immediately instead of
///    returning BUSY for up to 60 s, and cancels sibling worker buffers.
#[test]
fn session_manager_idle_expiry_and_worker_cancel_sync_deterministic_19224() {
    use crate::afxdp::binding_state::ExportBufferState;
    use crate::afxdp::coordinator::{EXPORT_WINDOW_IDLE_EXPIRY_NS, OpenExportAdoptResult};

    // --- Arm 1: mismatched token must NOT extend since_ns; busy expiry cancels buffers ---
    {
        let coord = Coordinator::new();
        let buf0 = Arc::new(ExportBufferState::new());
        let ack0 = Arc::new(AtomicU64::new(0));
        let t0 = 1_000_000_000u64; // synthetic 1 s timestamp (independent of host uptime)
        let seq = 1u64;
        let inc = coord.sessions.export_incarnation();
        buf0.push_export_open(seq, SessionDeltaInfo::default())
            .expect("fits");
        coord.sessions.open_export_begin(
            seq,
            t0,
            &[buf0.clone()],
            &[0],
            &[ack0],
            0,
            0x19224_a1,
            Arc::new(Mutex::new(VecDeque::new())),
            Arc::new(Mutex::new(FastSet::default())),
        );

        // At t0 + 30 s, a mismatched token must return TokenMismatch WITHOUT
        // advancing since_ns.
        let t_mid = t0 + EXPORT_WINDOW_IDLE_EXPIRY_NS / 2;
        assert!(matches!(
            coord.sessions.open_export_adopt(t_mid, inc, seq + 99),
            OpenExportAdoptResult::TokenMismatch {
                current_incarnation,
                current_sequence,
            } if current_incarnation == inc && current_sequence == seq
        ));

        // At t0 + 60 s (only 30 s after the bad probe), the window MUST expire
        // and cancel worker buffers.
        assert_eq!(
            coord
                .sessions
                .open_export_busy(t0 + EXPORT_WINDOW_IDLE_EXPIRY_NS),
            None,
            "mismatched continuation must not have extended since_ns"
        );
        assert!(
            buf0.is_cancelled(seq),
            "#19224: coordinator idle expiry in open_export_busy must cancel worker buffers"
        );
        assert_eq!(buf0.pending_len(), 0);
    }

    // --- Arm 2: open_export_adopt idle expiry cancels worker buffers ---
    {
        let coord = Coordinator::new();
        let buf0 = Arc::new(ExportBufferState::new());
        let ack0 = Arc::new(AtomicU64::new(0));
        let t0 = 2_000_000_000u64;
        let seq = 1u64;
        let inc = coord.sessions.export_incarnation();
        buf0.push_export_open(seq, SessionDeltaInfo::default())
            .expect("fits");
        coord.sessions.open_export_begin(
            seq,
            t0,
            &[buf0.clone()],
            &[0],
            &[ack0],
            0,
            0,
            Arc::new(Mutex::new(VecDeque::new())),
            Arc::new(Mutex::new(FastSet::default())),
        );

        assert!(matches!(
            coord
                .sessions
                .open_export_adopt(t0 + EXPORT_WINDOW_IDLE_EXPIRY_NS, inc, seq),
            OpenExportAdoptResult::NoOpenWindow
        ));
        assert!(
            buf0.is_cancelled(seq),
            "#19224: coordinator idle expiry in open_export_adopt must cancel worker buffers"
        );
        assert_eq!(buf0.pending_len(), 0);
    }

    // --- Arm 3: worker self-expiry cancels open_export immediately (no 60 s BUSY) ---
    {
        let coord = Coordinator::new();
        let buf0 = Arc::new(ExportBufferState::new());
        let buf1 = Arc::new(ExportBufferState::new());
        let ack0 = Arc::new(AtomicU64::new(0));
        let ack1 = Arc::new(AtomicU64::new(0));
        let t0 = 3_000_000_000u64;
        let seq = 1u64;
        let inc = coord.sessions.export_incarnation();
        buf0.push_export_open(seq, SessionDeltaInfo::default())
            .expect("fits");
        buf1.push_export_open(seq, SessionDeltaInfo::default())
            .expect("fits");
        coord.sessions.open_export_begin(
            seq,
            t0,
            &[buf0.clone(), buf1.clone()],
            &[0, 1],
            &[ack0.clone(), ack1.clone()],
            0,
            0,
            Arc::new(Mutex::new(VecDeque::new())),
            Arc::new(Mutex::new(FastSet::default())),
        );

        // Worker 0 self-expires before coordinator's 60 s mark.
        buf0.cancel_window(seq);
        assert_eq!(
            coord.sessions.open_export_busy(t0 + 10_000_000_000),
            None,
            "#19224: worker-self-expired window must not block fresh kicks with BUSY"
        );
        assert!(
            buf1.is_cancelled(seq),
            "#19224: clearing worker-expired window must also cancel sibling worker buffers"
        );
        assert_eq!(buf1.pending_len(), 0);

        // Same invariant for open_export_adopt when worker 0 self-expires.
        let seq2 = 2u64;
        buf0.push_export_open(seq2, SessionDeltaInfo::default())
            .expect("fits");
        buf1.push_export_open(seq2, SessionDeltaInfo::default())
            .expect("fits");
        coord.sessions.open_export_begin(
            seq2,
            t0,
            &[buf0.clone(), buf1.clone()],
            &[0, 1],
            &[ack0, ack1],
            0,
            0,
            Arc::new(Mutex::new(VecDeque::new())),
            Arc::new(Mutex::new(FastSet::default())),
        );
        buf0.cancel_window(seq2);
        assert!(matches!(
            coord
                .sessions
                .open_export_adopt(t0 + 10_000_000_000, inc, seq2),
            OpenExportAdoptResult::NoOpenWindow
        ));
        assert!(buf1.is_cancelled(seq2));
        assert_eq!(buf1.pending_len(), 0);
    }
}
