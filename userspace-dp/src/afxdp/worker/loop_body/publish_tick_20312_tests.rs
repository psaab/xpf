// #20312: behavioral publish-tick coverage for `worker_loop` and
// `maybe_publish_worker_runtime_tick`.
//
// Proves:
//   1. `maybe_publish_worker_runtime_tick` (the exact inlined helper executed by
//      `worker_loop`) does NOT refresh or publish binding counters before
//      `WR_PUBLISH_INTERVAL_NS` elapses, refreshes BOTH `new_flow_installs` and
//      all CoS queue-lease / wheel-advance / under-grant counters across all
//      bindings once the interval elapses, publishes them to `runtime_atomics`,
//      and advances `wr_last_publish_ns` so subsequent sub-interval calls stay
//      gated.
//   2. Spawning the real `worker_loop` thread (with an installed local entry
//      delivered via `WorkerCommand::UpsertLocal`) keeps `runtime_atomics`
//      unpublished before 1 s and publishes `wall_ns >= WR_PUBLISH_INTERVAL_NS`,
//      `session_table_entries == 1`, `max_sessions > 0`, and `thread_cpu_ns > 0`
//      once the real 1 s publish tick fires.

use super::*;
use crate::afxdp::cold_path_hist::WorkerColdPathAtomics;
use crate::afxdp::worker_runtime::{WorkerRuntimeAtomics, WorkerRuntimeCounters};
use crate::nat::NatDecision;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

fn test_entry_20312(src_port: u16) -> SyncedSessionEntry {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 212)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 212)),
        src_port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    SyncedSessionEntry {
        created_ns: 1,
        last_activity_ns: 1,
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
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
                neighbor_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
                src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]),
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
        metadata: SessionMetadata {
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            nat_scope_ifindex: None,
            peer_egress_ifindex: None,
            owner_rg_id: 1,
            fabric_ingress: false,
            is_reverse: false,
            forward_wire_alias_origin: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
        },
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0,
        generation: 0,
        session_id: 20312,
        tcp_close_class: 0,
        tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
        rev_packets: 0,
        fwd_packets: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
    }
}

#[test]
fn publish_tick_helper_gates_and_refreshes_binding_counters_20312() {
    let bindings: Vec<BindingWorker> = [7u64, 11, 101]
        .iter()
        .enumerate()
        .map(|(slot, installs)| {
            let mut binding = BindingWorker::new_for_mirror_test(slot as u32, 0, 24, slot as u32);
            binding
                .live
                .new_flow_installs
                .store(*installs, Ordering::Relaxed);
            binding.cos.cos_queue_lease_acquire_v8_calls = (slot as u64 + 1) * 13;
            binding.cos.cos_queue_lease_acquire_v8_granted_bytes = (slot as u64 + 1) * 1024;
            binding.cos.cos_wheel_ticks_advanced_total = (slot as u64 + 1) * 29;
            binding.cos.cos_wheel_ticks_advanced_max = [41u64, 97, 53][slot];
            binding.cos.cos_queue_lease_undergrants.class_cap = (slot as u64 + 1) * 3;
            binding
        })
        .collect();

    let mut table = SessionTable::new();
    let e = test_entry_20312(41001);
    assert!(table.install_with_protocol(
        e.key.clone(),
        e.decision.clone(),
        e.metadata.clone(),
        1_000,
        e.protocol,
        0,
    ));

    let runtime_atomics = WorkerRuntimeAtomics::new();
    let cold_path_atomics = WorkerColdPathAtomics::new();
    let mut wr_counters = WorkerRuntimeCounters::default();
    let mut wr_last_publish_ns = 10_000_000_000u64;
    let mut wr_prev_nat_collisions = 0u64;
    let mut wr_prev_shared_displacements = 0u64;

    // Sub-interval call MUST NOT refresh or publish (catches inverted guard or
    // refresh moved outside the WR_PUBLISH_INTERVAL_NS gate).
    let published_early = maybe_publish_worker_runtime_tick(
        0,
        wr_last_publish_ns + WR_PUBLISH_INTERVAL_NS - 1,
        &mut wr_last_publish_ns,
        &mut wr_counters,
        &bindings,
        &table,
        &mut wr_prev_nat_collisions,
        &mut wr_prev_shared_displacements,
        &runtime_atomics,
        &cold_path_atomics,
    );
    assert!(
        !published_early,
        "publish tick must not fire before WR_PUBLISH_INTERVAL_NS (#20312)"
    );
    assert_eq!(wr_counters.new_flow_installs, 0);
    assert_eq!(wr_counters.cos_queue_lease_acquire_v8_calls, 0);
    assert_eq!(runtime_atomics.snapshot().new_flow_installs, 0);

    // At the interval boundary, BOTH binding counter refreshes and table counts
    // MUST land on `runtime_atomics`.
    let t1 = wr_last_publish_ns + WR_PUBLISH_INTERVAL_NS;
    let published = maybe_publish_worker_runtime_tick(
        0,
        t1,
        &mut wr_last_publish_ns,
        &mut wr_counters,
        &bindings,
        &table,
        &mut wr_prev_nat_collisions,
        &mut wr_prev_shared_displacements,
        &runtime_atomics,
        &cold_path_atomics,
    );
    assert!(
        published,
        "publish tick must fire at WR_PUBLISH_INTERVAL_NS (#20312)"
    );
    assert_eq!(wr_last_publish_ns, t1);

    let snap = runtime_atomics.snapshot();
    assert_eq!(
        snap.new_flow_installs, 119,
        "new_flow_installs must sum across all bindings (7+11+101) (#20312)"
    );
    assert_eq!(
        snap.cos_queue_lease_acquire_v8_calls,
        13 + 26 + 39,
        "CoS v8 lease calls must sum across all bindings (#20312)"
    );
    assert_eq!(
        snap.cos_queue_lease_acquire_v8_granted_bytes,
        1024 + 2048 + 3072,
    );
    assert_eq!(snap.cos_wheel_ticks_advanced_total, 29 + 58 + 87);
    assert_eq!(snap.cos_wheel_ticks_advanced_max, 97);
    assert_eq!(snap.cos_queue_lease_undergrant.class_cap, 3 + 6 + 9);
    assert_eq!(snap.session_table_entries, 1);
    assert!(snap.max_sessions > 0);

    // Mutate binding counters immediately after publish; sub-interval call must
    // stay gated until a full second elapses from `t1`.
    bindings[0]
        .live
        .new_flow_installs
        .store(500, Ordering::Relaxed);
    let published_again = maybe_publish_worker_runtime_tick(
        0,
        t1 + 1_000,
        &mut wr_last_publish_ns,
        &mut wr_counters,
        &bindings,
        &table,
        &mut wr_prev_nat_collisions,
        &mut wr_prev_shared_displacements,
        &runtime_atomics,
        &cold_path_atomics,
    );
    assert!(!published_again);
    assert_eq!(runtime_atomics.snapshot().new_flow_installs, 119);
}

#[test]
fn worker_loop_publishes_runtime_counters_on_real_tick_20312() {
    let coord = Coordinator::new();
    let channel = RuntimeViewChannel::default();
    let mut shared = WorkerSharedDataplane::from_coord(&coord);
    shared.runtime = channel.reader();

    let commands: Arc<crate::afxdp::WorkerCommandQueue> =
        Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let stop = Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false));
    let heartbeat = Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0));
    let runtime_atomics = Arc::new(WorkerRuntimeAtomics::new());
    let (startup_tx, startup_rx) = std::sync::mpsc::channel();

    let control = WorkerControlChannels::new(
        commands.clone(),
        Vec::new(),
        Arc::new(WorkerCommandQueues::new(BTreeMap::new())),
        stop.clone(),
        heartbeat.clone(),
        Arc::new(AtomicU64::new(0)),
        Arc::new(crate::afxdp::binding_state::ExportBufferState::new()),
        None,
        startup_tx,
    );
    let plan = WorkerLaunchPlan::new(0, 0, Vec::new(), crate::PollMode::Interrupt);
    let cos = WorkerCoSState::from_coord(&coord);
    let telemetry = WorkerPublishedTelemetry::new(
        Arc::new(Mutex::new(ExceptionEventRing::new())),
        Arc::new(Mutex::new(VecDeque::new())),
        Arc::new(Mutex::new(None)),
        Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics.clone(),
        Arc::new(WorkerColdPathAtomics::new()),
    );

    let worker = std::thread::spawn(move || worker_loop(plan, shared, control, cos, telemetry));
    let _report = startup_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("worker startup report");

    // Immediately after startup (<1s), the ~1s publish tick has not fired yet.
    let initial = runtime_atomics.snapshot();
    assert_eq!(
        initial.wall_ns, 0,
        "worker_loop must not publish runtime counters before WR_PUBLISH_INTERVAL_NS (#20312)"
    );

    // Install one local entry via the real worker command queue so the first
    // ~1s publish tick observes a concrete non-zero table count.
    commands
        .lock()
        .expect("worker command queue")
        .push_back(WorkerCommand::UpsertLocal(test_entry_20312(41002)));

    let deadline = Instant::now() + Duration::from_secs(5);
    let snap = loop {
        let s = runtime_atomics.snapshot();
        if s.wall_ns > 0 && s.session_table_entries >= 1 {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "real worker_loop never published its ~1s runtime counters: wall_ns={}, entries={}",
            s.wall_ns,
            s.session_table_entries
        );
        std::thread::sleep(Duration::from_millis(20));
    };

    assert!(
        snap.wall_ns >= WR_PUBLISH_INTERVAL_NS,
        "published wall_ns={} must cover at least one WR_PUBLISH_INTERVAL_NS (#20312)",
        snap.wall_ns
    );
    assert_eq!(snap.session_table_entries, 1);
    assert!(snap.max_sessions > 0);
    assert!(snap.thread_cpu_ns > 0);

    stop.store(true, Ordering::Relaxed);
    worker.join().expect("worker join");
}
