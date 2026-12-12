// #19032: per-worker RX-poll progress epoch tests.
//
// Proves:
//   1. `WorkerRuntimeAtomics::rx_poll_epoch` is isolated on its own 64-byte
//      cache line and is never clobbered by the loop-top ~1s `publish()`.
//   2. `next_rx_poll_epoch` is strictly monotonic and skips 0 on wrap.
//   3. A real idle `worker_loop` (0 packets arriving, both BusyPoll and
//      Interrupt modes) advances BOTH `heartbeat` and `rx_poll_epoch`
//      (positive control: idle workers never trigger false RX-stall wedges).
//   4. Driving the `worker_loop` tick shape through `run_session_housekeeping`
//      returning `true` (`continue` before `poll_binding`) keeps `heartbeat`
//      fresh while `rx_poll_epoch` stays frozen, and resumes advancing once
//      ticks reach the binding sweep again.
//   5. Structural placement pin on `loop_body/mod.rs`: `heartbeat.store` <
//      `run_session_housekeeping` < `poll_binding` < `store_rx_poll_epoch`.
//   6. Coordinator + wire JSON carry `worker_rx_poll_epochs` alongside
//      `worker_heartbeats` with full backward compatibility (omitted when
//      empty/zero; decoded cleanly when absent).

use super::*;
use crate::afxdp::worker_runtime::{WorkerRuntimeAtomics, WorkerRuntimeCounters};
use crate::nat::NatDecision;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU32;
use std::time::{Duration, Instant};

#[test]
fn worker_runtime_atomics_rx_poll_epoch_cache_line_isolated_19032() {
    assert_eq!(std::mem::align_of::<WorkerRuntimeAtomics>(), 64);
    assert_eq!(std::mem::offset_of!(WorkerRuntimeAtomics, rx_poll_epoch), 0);
    assert_eq!(std::mem::offset_of!(WorkerRuntimeAtomics, wall_ns), 64);

    let atomics = WorkerRuntimeAtomics::new();
    assert_eq!(atomics.rx_poll_epoch(), 0);
    atomics.store_rx_poll_epoch(77);
    assert_eq!(atomics.rx_poll_epoch(), 77);

    // The ~1s loop-top publish runs BEFORE housekeeping and MUST NOT overwrite
    // or reset `rx_poll_epoch`.
    let counters = WorkerRuntimeCounters {
        wall_ns: 1_000_000_000,
        active_ns: 500_000_000,
        ..Default::default()
    };
    atomics.publish(&counters, 2_000_000_000);
    assert_eq!(
        atomics.rx_poll_epoch(),
        77,
        "loop-top runtime_atomics.publish() must not touch rx_poll_epoch"
    );
}

#[test]
fn next_rx_poll_epoch_monotonic_and_skips_zero_19032() {
    assert_eq!(next_rx_poll_epoch(0), 1);
    assert_eq!(next_rx_poll_epoch(1), 2);
    assert_eq!(next_rx_poll_epoch(u64::MAX - 1), u64::MAX);
    assert_eq!(
        next_rx_poll_epoch(u64::MAX),
        1,
        "wrapping past u64::MAX must skip 0 (reserved for never-swept)"
    );
}

fn run_idle_worker_advances_rx_poll_epoch(poll_mode: crate::PollMode) {
    let coord = Coordinator::new();
    let channel = RuntimeViewChannel::default();
    let mut shared = WorkerSharedDataplane::from_coord(&coord);
    shared.runtime = channel.reader();

    let commands: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let stop = Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false));
    let heartbeat = Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0));
    let runtime_atomics = Arc::new(WorkerRuntimeAtomics::new());
    let (startup_tx, startup_rx) = std::sync::mpsc::channel();

    let control = WorkerControlChannels::new(
        commands,
        Vec::new(),
        Arc::new(WorkerCommandQueues::new(BTreeMap::new())),
        stop.clone(),
        heartbeat.clone(),
        Arc::new(AtomicU64::new(0)),
        Arc::new(crate::afxdp::binding_state::ExportBufferState::new()),
        None,
        startup_tx,
    );
    let plan = WorkerLaunchPlan::new(0, 0, Vec::new(), poll_mode);
    let cos = WorkerCoSState::from_coord(&coord);
    let telemetry = WorkerPublishedTelemetry::new(
        Arc::new(Mutex::new(ExceptionEventRing::new())),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new(None)),
        Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics.clone(),
        Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
    );

    let worker = std::thread::spawn(move || worker_loop(plan, shared, control, cos, telemetry));
    let _report = startup_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("worker startup report");

    // Wait for an idle worker (0 packets arriving) to complete at least 5
    // binding-sweep iterations.
    let deadline = Instant::now() + Duration::from_secs(10);
    while runtime_atomics.rx_poll_epoch() < 5 {
        assert!(
            Instant::now() < deadline,
            "idle worker ({poll_mode:?}) failed to advance rx_poll_epoch: hb={}, epoch={}",
            heartbeat.load(Ordering::Relaxed),
            runtime_atomics.rx_poll_epoch()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let first_epoch = runtime_atomics.rx_poll_epoch();
    let first_hb = heartbeat.load(Ordering::Relaxed);
    assert!(first_hb > 0, "idle worker must stamp heartbeat");

    // Verify it continues advancing across subsequent idle ticks.
    let deadline = Instant::now() + Duration::from_secs(10);
    while runtime_atomics.rx_poll_epoch() <= first_epoch {
        assert!(
            Instant::now() < deadline,
            "idle worker ({poll_mode:?}) stalled rx_poll_epoch at {first_epoch}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    stop.store(true, Ordering::Relaxed);
    worker.join().expect("worker join");
}

#[test]
fn idle_worker_loop_advances_rx_poll_epoch_with_zero_packets_19032() {
    run_idle_worker_advances_rx_poll_epoch(crate::PollMode::BusyPoll);
    run_idle_worker_advances_rx_poll_epoch(crate::PollMode::Interrupt);
}

#[test]
fn pre_sweep_continue_stalls_rx_poll_epoch_while_heartbeat_advances_19032() {
    let mut table = SessionTable::new();
    let shared_synced = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_map = Arc::new(Mutex::new(FastMap::default()));
    let shared_fw = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rgs = SharedSessionOwnerRgIndexes::default();
    let runtime = RuntimeViewChannel::default();
    let rg_epochs: [AtomicU32; crate::afxdp::flow_cache::MAX_RG_EPOCHS] =
        std::array::from_fn(|_| AtomicU32::new(0));
    let worker_command_queues = crate::afxdp::types::WorkerCommandQueues::new(BTreeMap::new());
    let pptp_control = crate::session::pptp_control::PptpControlInbox::default();
    let own_queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let mut bindings: Vec<BindingWorker> = Vec::new();
    let binding_lookup = WorkerBindingLookup::default();
    let forwarding = ForwardingState::default();
    let ha_runtime: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();
    let shared_runtime = runtime.reader();
    let mut wedged = false;
    let mut shared_recycles: Vec<(u32, u64)> = Vec::new();
    let mut deferred_overflow: Vec<SessionDelta> = Vec::new();
    let mut close_barrier = super::close_barrier::ClosePermitBarrier::default();

    let stuck_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 19, 32)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 19, 32)),
        src_port: 19032,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 19, 1))),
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
    let metadata = SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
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
        nat_scope_ifindex: None,
    };

    let heartbeat = Arc::new(AtomicU64::new(0));
    let runtime_atomics = Arc::new(WorkerRuntimeAtomics::new());
    let mut rx_poll_epoch: u64 = 0;

    // One baseline tick without a blocked close: both heartbeat and rx_poll_epoch advance.
    let base_ns = 10_000_000_000u64;
    let tick_ns = 100_000u64; // 100 us (10 ticks per 1ms close barrier)
    let mut step = |now_ns: u64,
                    table: &mut SessionTable,
                    close_barrier: &mut super::close_barrier::ClosePermitBarrier|
     -> bool {
        heartbeat.store(now_ns, Ordering::Relaxed);
        let mut flush_deltas =
            |_t: &mut SessionTable, _: &mut [BindingWorker], _: &mut bool, _: &[SessionDelta]| {};
        if run_session_housekeeping(
            table,
            &mut bindings,
            &binding_lookup,
            &forwarding,
            &ha_runtime,
            now_ns,
            now_ns / 1_000_000_000,
            &rg_epochs,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            0,
            &worker_command_queues,
            &pptp_control,
            Some(&own_queue),
            &peer_worker_commands,
            &shared_synced,
            &shared_nat_map,
            &shared_fw,
            &shared_owner_rgs,
            &shared_runtime,
            &mut wedged,
            &mut shared_recycles,
            &mut deferred_overflow,
            close_barrier,
            &mut flush_deltas,
        ) {
            return true; // Mirrors `continue;` before the binding sweep
        }
        rx_poll_epoch = next_rx_poll_epoch(rx_poll_epoch);
        runtime_atomics.store_rx_poll_epoch(rx_poll_epoch);
        false
    };

    assert!(!step(base_ns, &mut table, &mut close_barrier));
    assert_eq!(heartbeat.load(Ordering::Relaxed), base_ns);
    assert_eq!(runtime_atomics.rx_poll_epoch(), 1);

    // Queue a Close whose tuple install permit is held externally so
    // `run_session_housekeeping` returns `true` (`continue` before sweep).
    table.emit_close_delta_with_origin(
        stuck_key.clone(),
        decision,
        metadata,
        SessionOrigin::ForwardFlow,
        false,
        0x1903_2001,
    );
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([stuck_key])
        .expect("hold tuple install permit");

    // Inside the close-permit barrier, every skipped tick stamps a fresh
    // heartbeat while `rx_poll_epoch` stays frozen at 1.
    let mut skipped_ticks = 0u64;
    let mut last_ts = base_ns;
    for i in 1..=8u64 {
        let ts = base_ns + i * tick_ns;
        let skipped = step(ts, &mut table, &mut close_barrier);
        assert!(skipped, "tick {i} inside barrier should skip RX");
        skipped_ticks += 1;
        assert!(
            heartbeat.load(Ordering::Relaxed) > last_ts,
            "heartbeat must keep advancing during skipped ticks"
        );
        last_ts = heartbeat.load(Ordering::Relaxed);
        assert_eq!(
            runtime_atomics.rx_poll_epoch(),
            1,
            "rx_poll_epoch must stay frozen while pre-sweep continue skips binding sweep"
        );
    }
    assert!(skipped_ticks >= 5);

    // Once the permit returns (or barrier expires) and RX polling resumes,
    // `rx_poll_epoch` advances immediately.
    drop(held);
    let resume_ts = base_ns + 20 * tick_ns;
    assert!(
        !step(resume_ts, &mut table, &mut close_barrier),
        "tick after permit release must reach binding sweep"
    );
    assert_eq!(runtime_atomics.rx_poll_epoch(), 2);
}

#[test]
fn worker_loop_places_rx_poll_epoch_store_after_housekeeping_and_poll_binding_19032() {
    let loop_src = include_str!("mod.rs");
    let lines: Vec<&str> = loop_src
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .collect();
    let hb = lines
        .iter()
        .position(|line| line.starts_with("heartbeat.store("))
        .expect("worker_loop must store heartbeat");
    let housekeeping = lines
        .iter()
        .position(|line| line.starts_with("if run_session_housekeeping("))
        .expect("worker_loop must call run_session_housekeeping");
    let poll = lines
        .iter()
        .position(|line| line.starts_with("if poll_binding("))
        .expect("worker_loop must call poll_binding");
    let epoch_store = lines
        .iter()
        .position(|line| line.starts_with("runtime_atomics.store_rx_poll_epoch("))
        .expect("worker_loop must store rx_poll_epoch after binding sweep");

    assert!(
        hb < housekeeping && housekeeping < poll && poll < epoch_store,
        "ordering violated: hb={hb}, housekeeping={housekeeping}, poll={poll}, \
         epoch_store={epoch_store}; rx_poll_epoch MUST be stamped AFTER housekeeping \
         and the binding sweep so pre-sweep continues stall it (#19032)"
    );
}

#[test]
fn status_projection_and_wire_carry_worker_rx_poll_epochs_backcompat_19032() {
    let mut coord = Coordinator::new();
    let mk_handle = |epoch: u64| {
        let atomics = Arc::new(WorkerRuntimeAtomics::new());
        atomics.store_rx_poll_epoch(epoch);
        WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(monotonic_nanos())),
            commands: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
            session_export_ack: Arc::new(AtomicU64::new(0)),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: atomics,
            cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
        }
    };
    coord
        .workers
        .register(0, WorkerRuntimeRecord::for_test(mk_handle(41)), None);
    coord
        .workers
        .register(1, WorkerRuntimeRecord::for_test(mk_handle(0)), None);

    assert_eq!(coord.worker_heartbeats().len(), 2);
    assert_eq!(coord.worker_rx_poll_epochs(), vec![41, 0]);
    let rows = coord.worker_runtime_snapshots();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].rx_poll_epoch, 41);
    assert_eq!(rows[1].rx_poll_epoch, 0);

    // Default specimens omit the new additive fields so protocol_wire_v1.json
    // stays byte-identical.
    let empty_status = serde_json::to_string(&crate::protocol::ProcessStatus::default())
        .expect("serialize default ProcessStatus");
    assert!(
        !empty_status.contains("worker_rx_poll_epochs"),
        "default ProcessStatus must omit empty worker_rx_poll_epochs: {empty_status}"
    );
    let empty_rt = serde_json::to_string(&crate::protocol::WorkerRuntimeStatus::default())
        .expect("serialize default WorkerRuntimeStatus");
    assert!(
        !empty_rt.contains("rx_poll_epoch"),
        "default WorkerRuntimeStatus must omit zero rx_poll_epoch: {empty_rt}"
    );

    // Populated ProcessStatus round-trips cleanly.
    let mut populated = crate::protocol::ProcessStatus::default();
    populated.worker_rx_poll_epochs = vec![41, 0];
    let wire = serde_json::to_string(&populated).expect("serialize populated ProcessStatus");
    assert!(wire.contains("\"worker_rx_poll_epochs\":[41,0]"));
    let decoded: crate::protocol::ProcessStatus =
        serde_json::from_str(&wire).expect("decode populated ProcessStatus");
    assert_eq!(decoded.worker_rx_poll_epochs, vec![41, 0]);

    // Legacy status omitting the field decodes to empty Vec.
    let legacy: crate::protocol::ProcessStatus =
        serde_json::from_str(r#"{"pid":123,"forwarding_armed":true}"#).expect("decode legacy");
    assert!(legacy.worker_rx_poll_epochs.is_empty());
}

/// #19032 (review Seat 3): drive the real `server::helpers::status::project_status`
/// call site against a `ServerState` with registered worker handles so deleting
/// `state.status.worker_rx_poll_epochs = state.afxdp.worker_rx_poll_epochs()`
/// in `server/helpers/status.rs` turns this cell RED.
#[test]
fn project_status_publishes_worker_rx_poll_epochs_19032() {
    let mk_handle = |epoch: u64| {
        let atomics = Arc::new(WorkerRuntimeAtomics::new());
        atomics.store_rx_poll_epoch(epoch);
        WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(monotonic_nanos())),
            commands: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
            session_export_ack: Arc::new(AtomicU64::new(0)),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: atomics,
            cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
        }
    };

    let mut afxdp = Coordinator::new();
    afxdp
        .workers
        .register(0, WorkerRuntimeRecord::for_test(mk_handle(41)), None);
    afxdp
        .workers
        .register(1, WorkerRuntimeRecord::for_test(mk_handle(73)), None);

    let mut state = crate::server::ServerState {
        status: crate::protocol::ProcessStatus::default(),
        snapshot: None,
        afxdp,
        state_writer: Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    };

    crate::server::helpers::status::project_status(&mut state);
    assert_eq!(
        state.status.worker_rx_poll_epochs,
        vec![41, 73],
        "project_status must project worker_rx_poll_epochs from Coordinator"
    );
    assert_eq!(state.status.worker_heartbeats.len(), 2);
    assert_eq!(state.status.worker_runtime.len(), 2);
    assert_eq!(state.status.worker_runtime[0].rx_poll_epoch, 41);
    assert_eq!(state.status.worker_runtime[1].rx_poll_epoch, 73);

    let wire = serde_json::to_string(&state.status).expect("serialize projected status");
    assert!(
        wire.contains("\"worker_rx_poll_epochs\":[41,73]"),
        "projected ProcessStatus JSON must carry worker_rx_poll_epochs: {wire}"
    );
}
