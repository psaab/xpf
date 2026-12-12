// Tests for afxdp/ha.rs — relocated from inline
// `#[cfg(test)] mod tests` to keep ha.rs under the modularity-discipline
// LOC threshold. Loaded as a sibling submodule via
// `#[path = "ha_tests.rs"]` from ha.rs.

use super::*;
use crate::afxdp::testfx::{
    test_forwarding_state_split_rgs, test_forwarding_state_with_fabric, test_key,
    test_metadata_for_ha as test_metadata, test_resolution,
};
use crate::test_zone_ids::*;
use std::time::{Duration, Instant};

fn active_ha_runtime(now_secs: u64) -> HAGroupRuntime {
    HAGroupRuntime {
        active: true,
        watchdog_timestamp: now_secs,
        lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
    }
}

fn inactive_ha_runtime(watchdog_timestamp: u64) -> HAGroupRuntime {
    HAGroupRuntime {
        active: false,
        watchdog_timestamp,
        lease: HAForwardingLease::Inactive,
    }
}

#[test]
fn demoted_owner_rgs_detects_active_to_inactive_transitions() {
    let previous = BTreeMap::from([(1, active_ha_runtime(11)), (2, active_ha_runtime(12))]);
    let current = BTreeMap::from([(1, inactive_ha_runtime(21)), (2, active_ha_runtime(22))]);

    assert_eq!(demoted_owner_rgs(&previous, &current), vec![1]);
}

#[test]
fn activated_owner_rgs_detects_inactive_to_active_transitions() {
    let previous = BTreeMap::from([(1, inactive_ha_runtime(11)), (2, active_ha_runtime(12))]);
    let current = BTreeMap::from([(1, active_ha_runtime(21)), (2, active_ha_runtime(22))]);

    assert_eq!(activated_owner_rgs(&previous, &current), vec![1]);
}

/// #10366: a state update can demote one RG and activate another. The worker
/// queue must apply the demotion before the activation refresh; otherwise the
/// refresh can publish a stale `WorkerLocalImport` origin after the demote's
/// provenance transition.
#[test]
fn update_ha_state_orders_demote_before_refresh_10366() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    let worker_commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(worker_commands.clone())),
        None,
    );

    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: false,
                ..HAGroupStatus::default()
            },
        ])
        .expect("seed active/inactive HA state");
    worker_commands.lock().expect("commands").clear();

    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: false,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                ..HAGroupStatus::default()
            },
        ])
        .expect("apply simultaneous demote and refresh");

    let commands = worker_commands.lock().expect("commands");
    assert!(matches!(
        commands.front(),
        Some(WorkerCommand::DemoteOwnerRGS { owner_rgs }) if owner_rgs == &vec![1]
    ));
    assert!(matches!(
        commands.get(1),
        Some(WorkerCommand::VacateAllSharedExactSlots)
    ));
    assert!(matches!(
        commands.get(2),
        Some(WorkerCommand::RefreshOwnerRGS { owner_rgs }) if owner_rgs == &vec![2]
    ));
}

#[test]
fn update_ha_state_seeds_lease_for_active_group_without_watchdog() {
    let coordinator = Coordinator::new();
    let before = monotonic_nanos() / 1_000_000_000;

    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 0,
            ..HAGroupStatus::default()
        }])
        .expect("update ha state");

    let after = monotonic_nanos() / 1_000_000_000;
    let state = coordinator.ha.rg_runtime.load();
    let group = state.get(&1).expect("ha group");
    assert!(group.active);
    assert_eq!(group.watchdog_timestamp, 0);
    assert!(matches!(group.lease, HAForwardingLease::ActiveUntil(until)
            if until >= before + HA_WATCHDOG_STALE_AFTER_SECS
                && until <= after + HA_WATCHDOG_STALE_AFTER_SECS));
    assert!(group.is_forwarding_active(after));
}

#[test]
fn update_ha_state_uses_receipt_anchored_ten_second_helper_lease_10791() {
    const EXPECTED_LEASE_SECS: u64 = 10;

    let coordinator = Coordinator::new();
    let before = monotonic_nanos() / 1_000_000_000;
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 0,
            ..HAGroupStatus::default()
        }])
        .expect("apply active HA update");
    let after = monotonic_nanos() / 1_000_000_000;
    let first_state = coordinator.ha.rg_runtime.load();
    let first = *first_state.get(&1).expect("first active group");
    let first_until = match first.lease {
        HAForwardingLease::ActiveUntil(until) => until,
        HAForwardingLease::Inactive => panic!("active receipt must seed a forwarding lease"),
    };
    assert!(first_until >= before + EXPECTED_LEASE_SECS);
    assert!(first_until <= after + EXPECTED_LEASE_SECS);
    drop(first_state);

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while monotonic_nanos() / 1_000_000_000 <= after {
        assert!(
            Instant::now() < wait_deadline,
            "monotonic receipt clock did not advance"
        );
        std::thread::yield_now();
    }
    let second_before = monotonic_nanos() / 1_000_000_000;
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: 0,
            ..HAGroupStatus::default()
        }])
        .expect("apply second active HA update");
    let second_after = monotonic_nanos() / 1_000_000_000;
    let second_state = coordinator.ha.rg_runtime.load();
    let second = *second_state.get(&1).expect("second active group");
    let second_until = match second.lease {
        HAForwardingLease::ActiveUntil(until) => until,
        HAForwardingLease::Inactive => panic!("second active receipt must refresh its lease"),
    };
    assert!(second_until >= second_before + EXPECTED_LEASE_SECS);
    assert!(second_until <= second_after + EXPECTED_LEASE_SECS);
    assert!(
        second_until > first_until,
        "later receipt must renew the lease from helper receipt time"
    );
    assert!(
        second.is_forwarding_active(second_until),
        "lease expiry boundary must be inclusive"
    );
    assert!(
        !second.is_forwarding_active(second_until + 1),
        "forwarding must stop after lease expiry"
    );
    drop(second_state);

    let future_watchdog = second_after + 20;
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: future_watchdog,
            ..HAGroupStatus::default()
        }])
        .expect("apply future-watchdog HA update");
    let future_state = coordinator.ha.rg_runtime.load();
    let future = *future_state.get(&1).expect("future-watchdog group");
    assert_eq!(
        future.lease,
        HAForwardingLease::ActiveUntil(future_watchdog + EXPECTED_LEASE_SECS)
    );
    drop(future_state);

    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: 0,
            ..HAGroupStatus::default()
        }])
        .expect("apply inactive HA update");
    let inactive_state = coordinator.ha.rg_runtime.load();
    let inactive = *inactive_state.get(&1).expect("inactive group");
    assert!(!inactive.active);
    assert_eq!(inactive.lease, HAForwardingLease::Inactive);
    assert!(!inactive.is_forwarding_active(monotonic_nanos() / 1_000_000_000));
}

#[test]
fn ha_groups_reports_forwarding_lease_status() {
    let coordinator = Coordinator::new();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    coordinator.ha.rg_runtime.store(Arc::new(BTreeMap::from([
        (1, active_ha_runtime(now_secs)),
        (2, inactive_ha_runtime(0)),
    ])));

    let groups = coordinator.ha_groups();

    assert!(groups.iter().any(|group| {
        group.rg_id == 1
            && group.active
            && group.forwarding_active
            && group.lease_state == "active"
            && group.lease_until >= now_secs
    }));
    assert!(groups.iter().any(|group| {
        group.rg_id == 2
            && !group.active
            && !group.forwarding_active
            && group.lease_state == "inactive"
            && group.lease_until == 0
    }));
}

#[test]
fn immediate_synced_bpf_programming_skips_locally_active_owner_rg() {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let state = BTreeMap::from([(1, active_ha_runtime(now_secs))]);

    assert!(!synced_entry_allows_local_replace(&state, 1, now_secs));
}

#[test]
fn immediate_synced_bpf_programming_skips_unknown_owner_when_any_rg_is_active() {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let state = BTreeMap::from([(1, active_ha_runtime(now_secs))]);

    assert!(!synced_entry_allows_local_replace(&state, 0, now_secs));
}

#[test]
fn immediate_synced_bpf_programming_allows_inactive_owner_rg() {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let state = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);

    assert!(synced_entry_allows_local_replace(&state, 1, now_secs));
}

// #16137: `test_resolution`, `test_key`, `test_metadata`, and the
// `test_forwarding_state_with_fabric` / `test_forwarding_state_split_rgs`
// builders now live once in `crate::afxdp::testfx` (imported above).
// `test_metadata` is imported as the HA variant (`fabric_ingress: true`),
// which is what the copy formerly here built; the forwarding builders
// now use the canonical zone ids (the former copy mapped sfmix->2,
// colliding with wan).

fn test_decision() -> SessionDecision {
    SessionDecision {
        resolution: test_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn test_worker_handle(commands: Arc<crate::afxdp::WorkerCommandQueue>) -> WorkerHandle {
    WorkerHandle {
        stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands,
        session_export_ack: Arc::new(AtomicU64::new(0)),
        cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: Arc::new(super::worker_runtime::WorkerRuntimeAtomics::new()),
        cold_path_atomics: Arc::new(super::cold_path_hist::WorkerColdPathAtomics::new()),
    }
}

#[test]
fn update_ha_state_prewarms_split_rg_reverse_sessions_on_activation() {
    use crate::afxdp::bpf_map::{RECORDER_ONLY_MAP_FD, clear_session_map_writes, session_map_writes};

    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let worker_commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(worker_commands.clone())),
        None,
    );

    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    // #2170 test fixture: no peer install generation.
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    refresh_reverse_prewarm_owner_rg_indexes(
        &coordinator
            .sessions
            .owner_rg_indexes
            .reverse_prewarm_sessions,
        &coordinator.forwarding,
        coordinator.dynamic_neighbors_ref(),
        None,
        Some(&entry),
    );

    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: false,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                ..HAGroupStatus::default()
            },
        ])
        .expect("seed initial HA state");
    coordinator.deferred_prewarm.wait_idle_for_test();
    worker_commands.lock().expect("commands").clear();
    clear_session_map_writes();

    // #18641 (B1): pause the deferred executor to assert exact AT-REPLY state.
    coordinator.deferred_prewarm.pause_for_test();
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                ..HAGroupStatus::default()
            },
        ])
        .expect("activate rg1");

    let reverse_key = reverse_session_key(&entry.key, entry.decision.nat);
    let reverse = coordinator
        .sessions
        .synced
        .lock()
        .expect("shared sessions")
        .get(&reverse_key)
        .cloned()
        .expect("reverse entry must be in shared map at reply");
    assert!(reverse.metadata.is_reverse);
    assert_eq!(reverse.metadata.owner_rg_id, 2);
    // #18641 (B1) + #287/#524: reverse steering row MUST be written in-request
    // BEFORE SetRGActive returns, not deferred with worker replica installs.
    assert!(
        session_map_writes()
            .iter()
            .rev()
            .find(|r| r.key == reverse_key)
            .is_some_and(|r| r.value.is_some()),
        "split-RG reverse steering row must be present at SetRGActive reply"
    );
    {
        let commands = worker_commands.lock().expect("commands");
        assert_eq!(
            commands.len(),
            1,
            "at reply only RefreshOwnerRGS may be queued; worker prewarm is deferred"
        );
        assert!(matches!(
            commands.front(),
            Some(WorkerCommand::RefreshOwnerRGS { owner_rgs }) if owner_rgs == &vec![1]
        ));
        assert!(
            commands.iter().all(|c| c.synced_upsert().is_none()),
            "zero per-entry UpsertSynced may be queued at reply"
        );
    }

    // #18792 (P3): RG activation no longer fans out deferred PrewarmKeys or
    // UpsertSynced to worker queues — in-request reverse synthesis and BPF
    // steering already cover the split-RG reverse on shared_sessions for lazy
    // first-packet materialization.
    coordinator.deferred_prewarm.resume_for_test();
    coordinator.deferred_prewarm.wait_idle_for_test();
    {
        let commands = worker_commands.lock().expect("commands");
        assert!(
            commands.iter().all(|cmd| cmd.prewarm_keys().is_none()),
            "P3 lazy activation must not enqueue PrewarmKeys on worker queues (#18792)"
        );
        assert!(
            commands.iter().all(|cmd| cmd.synced_upsert().is_none()),
            "P3 lazy activation must not enqueue UpsertSynced on worker queues (#18792)"
        );
    }
    let shared_rev = coordinator
        .sessions
        .synced
        .lock()
        .expect("synced")
        .get(&reverse_key)
        .cloned()
        .expect("split-RG reverse must remain in shared_sessions for lazy materialization");
    assert!(shared_rev.metadata.is_reverse);
    assert_eq!(shared_rev.metadata.owner_rg_id, 2);
}

#[test]
fn update_ha_state_demotion_recovers_from_poisoned_worker_command_mutex() {
    // #1790 regression: update_ha_state publishes the new HA state via
    // rg_runtime.store BEFORE propagating demotion side effects. The
    // demote loop used to `?`-return on a poisoned worker command mutex,
    // so a retry diffed against the already-stored state (empty
    // demoted_rgs) and the demotion was permanently lost — partial
    // worker delivery, no demote_shared_owner_rgs, no epoch bump.
    // Poison one of three worker command mutexes and assert the SAME
    // call still completes ALL propagation and returns Ok.
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    let worker_queues: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = (0..3u32)
        .map(|_| Arc::new(crate::afxdp::WorkerCommandQueue::new()))
        .collect();
    for (worker_id, queue) in worker_queues.iter().enumerate() {
        coordinator.workers.register(
            worker_id as u32,
            WorkerRuntimeRecord::for_test(test_worker_handle(queue.clone())),
            None,
        );
    }

    // Locally-owned (non-peer-synced) shared session in RG 1. The
    // demotion must flip its origin to a peer-synced one via
    // demote_shared_owner_rgs.
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::ForwardFlow,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    // #2170 test fixture: no peer install generation.
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );

    // Previous state: RG 1 locally owned (active).
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("seed active HA state");
    coordinator.deferred_prewarm.wait_idle_for_test();
    for queue in &worker_queues {
        queue.lock().expect("commands").clear();
    }

    // Poison one worker's command mutex deterministically: a thread
    // panics while holding the lock, and join() observes the panic, so
    // the mutex is poisoned before update_ha_state runs.
    let to_poison = worker_queues[1].clone();
    let poisoner = std::thread::spawn(move || {
        let _guard = to_poison.lock().expect("lock before poisoning");
        panic!("poison worker command mutex");
    })
    .join();
    assert!(poisoner.is_err(), "poisoning thread must panic");
    assert!(
        worker_queues[1].lock().is_err(),
        "worker 1 command mutex must be poisoned"
    );

    let epoch_before = coordinator.rg_epochs[1].load(Ordering::Acquire);

    // New state: RG 1 demoted. Must return Ok (no early return) and
    // apply every side effect despite the poisoned mutex.
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("update_ha_state must recover from poisoned worker mutex");

    // ALL workers — the poisoned one included (recovered via
    // into_inner) — received both demote commands.
    for (worker_id, queue) in worker_queues.iter().enumerate() {
        let pending = queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            pending.iter().any(|command| matches!(
                command,
                WorkerCommand::DemoteOwnerRGS { owner_rgs } if owner_rgs == &vec![1]
            )),
            "worker {worker_id} missing DemoteOwnerRGS for RG 1"
        );
        assert!(
            pending
                .iter()
                .any(|command| matches!(command, WorkerCommand::VacateAllSharedExactSlots)),
            "worker {worker_id} missing VacateAllSharedExactSlots"
        );
    }

    // demote_shared_owner_rgs ran: the locally-owned RG 1 entry was
    // marked peer-synced.
    let demoted = coordinator
        .sessions
        .synced
        .lock()
        .expect("shared sessions")
        .get(&entry.key)
        .cloned()
        .expect("shared entry survives demotion");
    assert!(
        demoted.origin.is_peer_synced(),
        "demotion must mark the shared entry peer-synced"
    );

    // The demoted RG's flow-cache epoch was bumped exactly once.
    assert_eq!(
        coordinator.rg_epochs[1].load(Ordering::Acquire),
        epoch_before + 1,
        "rg_epochs[1] must be bumped by the demotion"
    );
}

#[test]
fn prewarm_recovers_from_poisoned_shared_session_mutex() {
    // #2402 regression: the activation prewarm path acquired the shared
    // session mutex with `.lock().map(..).unwrap_or_default()`. If a
    // worker thread had panicked while holding that lock, `lock()` returns
    // Err, the `.map(..)` closure is SKIPPED, and `unwrap_or_default()`
    // substitutes EMPTY (forward_entries, reverse_entries) — so RG
    // activation proceeded as if there were NO sessions to promote and
    // silently dropped every active synced session at the moment of
    // failover. The fix recovers the poisoned guard
    // (`lock_shared_recover` / `into_inner`) and promotes the EXISTING
    // sessions. This test populates a shared session, poisons the mutex,
    // runs prewarm, and asserts the reverse companion is still
    // synthesized + published (with the old code it would be absent).
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    let worker_commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());

    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    refresh_reverse_prewarm_owner_rg_indexes(
        &coordinator
            .sessions
            .owner_rg_indexes
            .reverse_prewarm_sessions,
        &coordinator.forwarding,
        coordinator.dynamic_neighbors_ref(),
        None,
        Some(&entry),
    );

    // Poison the shared session mutex deterministically: a thread panics
    // while holding the lock, and join() observes the panic.
    let to_poison = coordinator.sessions.synced.clone();
    let poisoner = std::thread::spawn(move || {
        let _guard = to_poison.lock().expect("lock before poisoning");
        panic!("poison shared session mutex");
    })
    .join();
    assert!(poisoner.is_err(), "poisoning thread must panic");
    assert!(
        coordinator.sessions.synced.lock().is_err(),
        "shared session mutex must be poisoned"
    );

    let recoveries_before =
        super::shared_ops::SHARED_SESSION_POISON_RECOVERIES.load(Ordering::Relaxed);

    let ha_state = BTreeMap::from([(1, active_ha_runtime(1_000)), (2, active_ha_runtime(1_000))]);
    prewarm_reverse_synced_sessions_for_owner_rgs(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        std::slice::from_ref(&worker_commands),
        SteeringMap::unshared_for_test(-1),
        &coordinator.forwarding,
        &ha_state,
        coordinator.dynamic_neighbors_ref(),
        &[1, 2],
        1_000,
    );

    // The poisoned guard was recovered, not swallowed.
    assert!(
        super::shared_ops::SHARED_SESSION_POISON_RECOVERIES.load(Ordering::Relaxed)
            > recoveries_before,
        "prewarm must recover (count) the poisoned shared session lock"
    );

    // Fail-on-revert: with the old `.unwrap_or_default()`, the poisoned
    // lock yields empty entries and the reverse companion is NEVER
    // published — this lookup returns None and the assert fails.
    let reverse_key = reverse_session_key(&entry.key, entry.decision.nat);
    let reverse = coordinator
        .sessions
        .synced
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&reverse_key)
        .cloned()
        .expect("reverse companion must survive a poisoned shared lock");
    assert!(reverse.metadata.is_reverse);

    // The worker also received the reverse PrewarmKeys item (promotion was not
    // silently dropped).
    let commands = worker_commands
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert!(
        // #18641 (B1): the prewarm restores through chunked `PrewarmKeys`.
        commands.iter().any(|command| command
            .prewarm_keys()
            .is_some_and(|keys| keys.iter().any(|item| item.key == reverse_key))),
        "worker must receive the recovered reverse restore key"
    );
}

// --- #4069 RG-activation prewarm dedup is O(N+M), not O(N·M) --------------

#[test]
fn merge_owner_rg_candidate_keys_preserves_order_and_dedups() {
    // The merge must be a stable, deduplicated union: forward keys in their
    // original order, then each reverse key not already present in first-seen
    // order, with duplicates (cross-list AND repeated within reverse) removed.
    // This is the exact semantic contract the O(N+M) hash-set rewrite must
    // preserve versus the former O(N·M) `Vec::contains` dedup.
    let key = |port: u16| SessionKey {
        src_port: port,
        ..test_key()
    };
    let forward = vec![key(1), key(2), key(3)];
    // reverse: key(2) is already in forward (drop), key(10)/key(11) are new,
    // the second key(10) is a within-reverse duplicate (drop).
    let reverse = vec![key(2), key(10), key(11), key(10)];

    let merged = merge_owner_rg_candidate_keys(forward, reverse);

    assert_eq!(
        merged,
        vec![key(1), key(2), key(3), key(10), key(11)],
        "merge must keep forward order then append new reverse keys, deduped"
    );
}

#[test]
fn merge_owner_rg_candidate_keys_scales_linearly_not_quadratically() {
    // RED-on-revert: the former O(N·M) `Vec::contains` dedup re-scanned the
    // growing forward Vec once per reverse key. At N = M = 200_000 that is on
    // the order of 4e10 SessionKey comparisons — tens of seconds to minutes.
    // The O(N+M) hash-set merge completes in well under a second, so this
    // generous 5s budget passes on the fix and blows out (RED) on a quadratic
    // regression. Every key is distinct, so nothing is deduped and the merge
    // performs the full N+M of work (worst case for the old linear scan too,
    // which never finds a match and walks the entire forward Vec each time).
    const N: u32 = 200_000;
    let distinct_key = |i: u32| SessionKey {
        // 10.x.x.x — encode i into the low 24 bits so every key is unique.
        src_ip: IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | (i & 0x00ff_ffff))),
        ..test_key()
    };
    let forward: Vec<SessionKey> = (0..N).map(distinct_key).collect();
    let reverse: Vec<SessionKey> = (N..2 * N).map(distinct_key).collect();

    let start = std::time::Instant::now();
    let merged = merge_owner_rg_candidate_keys(forward, reverse);
    let elapsed = start.elapsed();

    assert_eq!(
        merged.len() as u32,
        2 * N,
        "all keys are distinct — the union must contain every one"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "O(N+M) prewarm merge took {elapsed:?} for N=M={N}; a quadratic \
         Vec::contains regression (O(N·M)) would blow this 5s budget"
    );
}

// --- #2170 install-generation guard (helper-side belt-and-suspenders) -----

fn synced_entry_with_generation(generation: u64) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0,
    generation,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    }
}

fn synced_generation(coordinator: &Coordinator, key: &SessionKey) -> Option<u64> {
    coordinator
        .sessions
        .synced
        .lock()
        .expect("shared sessions")
        .get(key)
        .map(|entry| entry.generation)
}

// #6819 R3: the property the whole counter-scoping change exists to establish,
// bound DETERMINISTICALLY.
//
// Every other assertion on these three counters is a DELTA capture (`let before
// = ...` then `before + 1` or `== before`). A process-global satisfies every one
// of them identically whenever tests do not interleave — and the sanctioned gate
// (`make test-rust`) pins `-- --test-threads=1`, so WITHOUT this test, reverting
// any of the three fields to a `static` leaves the entire gated suite GREEN.
// That is measured, not assumed: reverting `import_cap_drops` reds 24 of 60
// PARALLEL runs and 0 of 12 single-threaded ones; reverting both stale counters
// reds 43 of 60 parallel and 0 of 5 single-threaded.
//
// This test does not depend on interleaving at all, so it reds at ANY thread
// count including the gate's. It drives one refusal of each kind on a BUSY
// coordinator and asserts that an IDLE coordinator, alive in the same process,
// observed none of them. Under a process-global the idle instance reads the busy
// instance's increments and every assertion in the final block fails.
#[test]
fn refusal_counters_are_per_coordinator_not_process_global() {
    let mut busy = Coordinator::new();
    let idle = Coordinator::new();

    // Both instances start clean. (Also the reason the `== before` captures
    // elsewhere in this file are now always `0 == 0` — see the note on
    // `current_generation_install_and_delete_still_apply_on_poisoned_shared_mutex`.)
    //
    // These carry the SAME diagnostic as the payload assertions at the bottom,
    // because under the sanctioned gate they are what actually fires. libtest
    // runs alphabetically at `--test-threads=1`, so `current_generation_…` (c),
    // `delete_synced_session_gen_…` (d) and `over_ceiling_import_…` (o) all
    // execute BEFORE `refusal_counters_…` (r) and would have already bumped a
    // restored global. A bare `assert_eq!(x, 0)` here reports `left: 1,
    // right: 0` with no explanation, forty lines above the sentence that
    // explains it — and the payload assertions below are reachable only when
    // this test is run in isolation, which is not how `make test-rust` runs it.
    assert_eq!(
        idle.session_install_stale_ignored_total(),
        0,
        "precondition: a fresh Coordinator must read zero stale-install \
         refusals — a nonzero value here means an EARLIER test's refusal leaked \
         in, i.e. `install_stale_ignored` is process-global again (#6819)"
    );
    assert_eq!(
        idle.session_delete_stale_ignored_total(),
        0,
        "precondition: a fresh Coordinator must read zero stale-delete \
         refusals — a nonzero value here means an EARLIER test's refusal leaked \
         in, i.e. `delete_stale_ignored` is process-global again (#6819)"
    );
    assert_eq!(
        idle.synced_import_cap_drops_total(),
        0,
        "precondition: a fresh Coordinator must read zero cap drops — a nonzero \
         value here means an EARLIER test's refusal leaked in, i.e. \
         `import_cap_drops` is process-global again (#6819)"
    );

    // Entry cap = 3 (one local row plus the imported forward/reverse pair).
    busy.synced_import_cap_override
        .store(1, std::sync::atomic::Ordering::Relaxed);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    busy.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    seed_local_shared_rows(&busy, 1);


    let key = test_key();
    busy.upsert_synced_session(synced_entry_with_generation(2));
    // (a) stale install — refused, counted.
    busy.upsert_synced_session(synced_entry_with_generation(1));
    // (b) stale delete — refused, counted; the entry survives.
    busy.delete_synced_session_gen(key.clone(), 1, false);
    // (c) over-ceiling NEW forward — the map already holds the forward + its
    // synthesized reverse, so it is at the entry cap. Refused, counted.
    busy.upsert_synced_session(synced_entry_port(2000, 0));

    assert_eq!(
        busy.session_install_stale_ignored_total(),
        1,
        "setup: the busy coordinator must have refused exactly one stale install"
    );
    assert_eq!(
        busy.session_delete_stale_ignored_total(),
        1,
        "setup: the busy coordinator must have refused exactly one stale delete"
    );
    assert_eq!(
        busy.synced_import_cap_drops_total(),
        1,
        "setup: the busy coordinator must have refused exactly one over-ceiling \
         import"
    );

    // THE BINDING ASSERTIONS. A process-global would have leaked all three of
    // the refusals above into this second, untouched Coordinator.
    assert_eq!(
        idle.session_install_stale_ignored_total(),
        0,
        "a second Coordinator observed another instance's stale-install \
         refusal — `install_stale_ignored` is process-global again (#6819)"
    );
    assert_eq!(
        idle.session_delete_stale_ignored_total(),
        0,
        "a second Coordinator observed another instance's stale-delete \
         refusal — `delete_stale_ignored` is process-global again (#6819)"
    );
    assert_eq!(
        idle.synced_import_cap_drops_total(),
        0,
        "a second Coordinator observed another instance's over-ceiling import \
         refusal — `import_cap_drops` is process-global again (#6819)"
    );
}

// A stale-generation upsert (gen=1 after gen=2 is stored) must be refused so
// the per-key stored generation never regresses (the delayed-stale-install
// variant, SMR C3). Mirrors the Go install guard.
#[test]
fn upsert_synced_session_refuses_stale_generation_install() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let before = coordinator.session_install_stale_ignored_total();

    coordinator.upsert_synced_session(synced_entry_with_generation(2));
    assert_eq!(synced_generation(&coordinator, &key), Some(2));

    // Delayed stale install (gen=1) — must be refused, stored gen stays 2.
    coordinator.upsert_synced_session(synced_entry_with_generation(1));
    assert_eq!(
        synced_generation(&coordinator, &key),
        Some(2),
        "stale-generation install rolled the stored generation back"
    );
    assert_eq!(
        coordinator.session_install_stale_ignored_total(),
        before + 1,
        "stale install should be counted"
    );

    // #6819 §7 positive control. Without this leg the test accepts a guard
    // that refuses EVERY generation-1 install, or every install whose
    // generation differs from the stored one — rejecting the whole category
    // still yields "stored stays 2, counter +1". Pin that the refusal is
    // SELECTIVE, so the test carries its own control rather than depending on
    // `upsert_synced_session_applies_equal_and_newer_generation` being read
    // alongside it.
    coordinator.upsert_synced_session(synced_entry_with_generation(3));
    assert_eq!(
        synced_generation(&coordinator, &key),
        Some(3),
        "a NEWER-generation install must still apply — the guard refuses only \
         strictly-older generations, not every generation change"
    );
    assert_eq!(
        coordinator.session_install_stale_ignored_total(),
        before + 1,
        "a legitimate newer install must not bump the stale-refusal counter"
    );
}
// #13709: the generation/ownership guards must evaluate the entry stored
// when the tuple lease is held, not the snapshot taken before it. The hook
// installs a replacement deterministically in that window; on current
// master the gen-1 import then overwrites the gen-5 entry.
#[test]
fn upsert_stale_generation_arriving_during_snapshot_window_is_refused_13709() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let domain = coordinator.session_domain().clone();
    let replacement = synced_entry_with_generation(5);
    domain.set_synced_upsert_after_snapshot_hook_for_test(move |domain, _key| {
        crate::afxdp::shared_ops::publish_shared_session(
            &domain.sessions.synced,
            &domain.sessions.nat,
            &domain.sessions.forward_wire,
            &domain.sessions.owner_rg_indexes,
            &replacement,
        );
    });
    let outcome = coordinator.upsert_synced_session(synced_entry_with_generation(1));
    assert_eq!(
        outcome,
        super::session_import::SyncedImportOutcome::RejectedStaleGeneration,
        "#13709: stale import racing a newer install must be refused under the lease"
    );
    assert_eq!(
        synced_generation(&coordinator, &key),
        Some(5),
        "#13709: stale import overwrote the newer stored generation"
    );
}

// #13709 local-ownership twin: a local-promoted entry installed in the
// snapshot window must not be overwritten by a peer-synced import.
#[test]
fn upsert_peer_against_local_arriving_during_snapshot_window_keeps_local_13709() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    coordinator
        .ha
        .rg_runtime
        .store(Arc::new(BTreeMap::from([(1, active_ha_runtime(now_secs))])));
    let domain = coordinator.session_domain().clone();
    let mut local = synced_entry_with_generation(5);
    local.origin = SessionOrigin::ForwardFlow;
    assert!(
        !synced_entry_allows_local_replace(
            &coordinator.ha.rg_runtime.load(),
            1,
            monotonic_nanos() / 1_000_000_000,
        ),
        "fixture must make RG 1 locally forwarding-active"
    );
    let replacement = local.clone();
    domain.set_synced_upsert_after_snapshot_hook_for_test(move |domain, _key| {
        crate::afxdp::shared_ops::publish_shared_session(
            &domain.sessions.synced,
            &domain.sessions.nat,
            &domain.sessions.forward_wire,
            &domain.sessions.owner_rg_indexes,
            &replacement,
        );
    });
    let outcome = coordinator.upsert_synced_session(synced_entry_with_generation(6));
    assert_eq!(
        outcome,
        super::session_import::SyncedImportOutcome::Applied,
        "a peer import refused by local ownership remains a non-error apply"
    );
    let stored = coordinator
        .sessions
        .synced
        .lock()
        .expect("shared sessions")
        .get(&key)
        .cloned();
    assert_eq!(
        stored.as_ref().map(|entry| entry.generation),
        Some(5),
        "#13709: peer import overwrote a local entry installed in the window"
    );
    assert!(
        stored.is_some_and(|entry| !entry.origin.is_peer_synced()),
        "#13709: stored entry lost local ownership to the racing peer import"
    );
}

// ── #5674/#18687: synced-import replicated node admission bound ──────
//
// Peer-synced imports and local session rows share `sessions.synced`. The
// local admission ceiling is N entries; each imported forward contributes a
// forward row and synthesized reverse, so the aggregate bound is N + 2N = 3N,
// independent of how many worker replicas consume the imports.
//
// This test pins: (a) N pre-existing local rows plus a full peer population of
// N forward imports fit; (b) the next forward is rejected and never fanned
// out; (c) replacing an admitted key still applies at the aggregate ceiling.
//
// PARENT-RED recipe: neutralize the projected-entry-cap rejection in
// `upsert_synced_session`. The over-ceiling key then lands in the shared map +
// worker queue, so the refusal assertions below fail. Target-count = 1 gate.
fn synced_entry_port(port: u16, generation: u64) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: SessionKey {
        src_port: port,
        ..test_key()
    },
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    }
}

fn seed_local_shared_rows(coordinator: &Coordinator, count: u16) {
    let mut sessions = coordinator.sessions.synced.lock().expect("shared sessions");
    for offset in 0..count {
        let mut entry = synced_entry_port(3000 + offset, 0);
        entry.origin = SessionOrigin::ForwardFlow;
        sessions.insert(entry.key.clone(), entry);
    }
}


#[test]
fn synced_import_cap_rejects_over_ceiling_import_and_does_not_fan_out_18687() {
    let mut coordinator = Coordinator::new();
    // The override supplies a small per-table ceiling so the production 3x
    // aggregate ENTRY conversion is testable without inserting 131072 rows.
    // Worker count must not multiply the replicated node ceiling.
    const LOGICAL_CEILING: u16 = 3;
    coordinator.synced_import_cap_override.store(
        LOGICAL_CEILING as usize,
        std::sync::atomic::Ordering::Relaxed,
    );
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    const WORKERS: usize = 3;
    for worker in 0..WORKERS {
        coordinator.workers.register(
            worker as u32,
            WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
            None,
        );
    }
    seed_local_shared_rows(&coordinator, LOGICAL_CEILING);


    let before = coordinator.synced_import_cap_drops_total();

    // (a) N local shared rows plus a FULL peer table — LOGICAL_CEILING
    // forward sessions, each publishing a forward + synthesized reverse =
    // 2×LOGICAL_CEILING imported entries — must all admit. If worker count
    // were still multiplied into the cap, the over-ceiling import below would
    // be admitted.
    let mut admitted_keys = Vec::new();
    for i in 0..LOGICAL_CEILING {
        let entry = synced_entry_port(1000 + i, 0);
        let key = entry.key.clone();
        coordinator.upsert_synced_session(entry);
        assert!(
            synced_generation(&coordinator, &key).is_some(),
            "forward session {i} within the ceiling must be admitted beside a \
             full local table"
        );
        admitted_keys.push(key);
    }
    assert_eq!(
        coordinator.sessions.synced.lock().expect("shared sessions").len(),
        3 * LOGICAL_CEILING as usize,
        "N local rows plus 2N peer rows must exactly fill the 3N aggregate cap"
    );
    assert_eq!(
        coordinator.synced_import_cap_drops_total(),
        before,
        "a full local table plus a full symmetric-peer population must import \
         with NO cap drop — a nonzero count is the #5674 under-sync regression"
    );

    // (b) BEYOND the peer table ceiling: with N local rows already present,
    // the next new forward would exceed the aggregate 3N bound and is rejected.
    let rejected = synced_entry_port(2000, 0);
    let rejected_key = rejected.key.clone();
    coordinator.upsert_synced_session(rejected);
    assert!(
        synced_generation(&coordinator, &rejected_key).is_none(),
        "an over-ceiling synced FORWARD import must be REJECTED, not admitted \
         past the aggregate cap (#5674 admission bound)"
    );
    assert_eq!(
        coordinator.synced_import_cap_drops_total(),
        before + 1,
        "the rejected over-ceiling import must bump synced_import_cap_drops"
    );

    // #18792 (P1): neither rejected nor admitted synced imports eagerly fan out
    // `WorkerCommand::UpsertSynced` to worker command queues. Admitted sessions
    // live in `shared_sessions` (lazy materialization); rejected ones do not.
    {
        let pending = commands.lock().expect("commands");
        assert!(
            pending.iter().all(|cmd| cmd.synced_upsert().is_none()),
            "synced imports must not eagerly fan out UpsertSynced to worker queues (#18792)"
        );
    }
    assert!(
        synced_generation(&coordinator, &admitted_keys[0]).is_some(),
        "the admitted within-ceiling sessions must be published in shared_sessions"
    );

    // (c) A REPLACE of an already-admitted key is NOT subject to the cap (it
    // does not grow the map) — an in-flight synced session keeps refreshing at
    // the ceiling. A newer-generation upsert of an admitted key applies even
    // though the shared map is at the entry cap, and it is NOT counted as a
    // drop.
    let drops_after_reject = coordinator.synced_import_cap_drops_total();
    coordinator.upsert_synced_session(synced_entry_port(1000, 7));
    assert_eq!(
        synced_generation(&coordinator, &admitted_keys[0]),
        Some(7),
        "a REPLACE of an existing synced key must apply at the ceiling (the \
         cap gates NEW forward keys, never a refresh) — else a legitimate \
         failover session-refresh would be dropped"
    );
    assert_eq!(
        coordinator.synced_import_cap_drops_total(),
        drops_after_reject,
        "a replace at the ceiling must NOT count as a cap drop"
    );
}

// #5154: the #5674 ceiling read must RECOVER poison too. The test above
// exercises the ceiling on a HEALTHY mutex, so it cannot see the fail-open:
// `upsert_synced_session` read the map length with
// `.lock().map(|s| s.len()).unwrap_or(0)`, which on a poisoned mutex yields
// 0 — and `0 >= synced_cap` is false for ANY nonzero cap, so the aggregate
// admission bound was skipped entirely and the over-ceiling import was
// admitted AND fanned out to every live worker queue. Identical fail-open shape to
// the two generation guards, in the same critical section, reached by the
// same contained worker panic.
//
// PARENT-RED recipe: revert ONLY the length read to
// `.lock().map(|s| s.len()).unwrap_or(0)`, ORDERED BEFORE the recovered
// stored-entry read. The ordering is load-bearing: `lock_shared_recover`
// calls `clear_poison()`, so a swallowing read placed AFTER it observes a
// healthy mutex and the mutation is invisible. Target-count = 1 read site.
#[test]
fn over_ceiling_import_rejected_on_poisoned_shared_mutex() {
    let mut coordinator = Coordinator::new();
    const LOGICAL_CEILING: u16 = 3;
    coordinator.synced_import_cap_override.store(
        LOGICAL_CEILING as usize,
        std::sync::atomic::Ordering::Relaxed,
    );
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );

    // Fill the aggregate cap: N local rows plus N peer forwards, each of
    // which publishes a forward key AND a synthesized reverse companion.
    seed_local_shared_rows(&coordinator, LOGICAL_CEILING);
    for i in 0..LOGICAL_CEILING {
        let entry = synced_entry_port(1000 + i, 0);
        let key = entry.key.clone();
        coordinator.upsert_synced_session(entry);
        assert!(
            synced_generation_recovered(&coordinator, &key).is_some(),
            "setup: forward {i} within the ceiling must be admitted beside \
             local rows before the map reaches its aggregate cap"
        );
    }

    let before = coordinator.synced_import_cap_drops_total();

    poison_shared_synced(&coordinator);

    // A NEW forward key beyond the ceiling, arriving while the mutex is
    // poisoned, must still be drop-newest REJECTED.
    let rejected = synced_entry_port(2000, 0);
    let rejected_key = rejected.key.clone();
    coordinator.upsert_synced_session(rejected);

    assert!(
        synced_generation_recovered(&coordinator, &rejected_key).is_none(),
        "a poisoned shared mutex let an over-ceiling synced import through — \
         the #5674 admission bound read the map length as 0 via the \
         non-recovering read, so the ceiling never evaluated while the \
         recovering write published the entry anyway"
    );
    assert_eq!(
        coordinator.synced_import_cap_drops_total(),
        before + 1,
        "the over-ceiling import must be REFUSED and counted on a poisoned \
         mutex, exactly as on a healthy one"
    );

    // And it must not reach any worker queue — the #5674 per-worker
    // multiplication bound has to hold on the poisoned path too.
    let pending = commands.lock().expect("commands");
    assert!(
        !pending.iter().any(|cmd| {
            matches!(cmd, WorkerCommand::UpsertSynced(entry) if entry.key == rejected_key)
        }),
        "a rejected over-ceiling import must not be fanned out to any worker \
         command queue, even when the shared mutex was poisoned"
    );
}

// #6819 §7/#18687: the admission cells use a per-table override to make the
// boundary reachable, but they still run the same 3x aggregate entry
// conversion. This cell leaves the override at zero and pins the production
// node ceiling and worker-count independence with three registered workers.
// Restoring `records.len() * DEFAULT_MAX_SESSIONS * 2` makes the old cap twice
// the expected aggregate cap and lets the refusal cell over-admit.
#[test]
fn synced_import_cap_production_formula_is_three_times_replicated_node_ceiling() {
    let mut coordinator = Coordinator::new();
    assert_eq!(
        coordinator
            .synced_import_cap_override
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "this test must exercise the production ceiling, not the test override"
    );
    let per_table_ceiling = crate::session::REPLICATED_NODE_SESSION_CEILING;
    assert!(
        per_table_ceiling > 0,
        "the replicated node ceiling must be positive or its 3x aggregate \
         entry-cap assertion is vacuous"
    );
    assert_eq!(
        per_table_ceiling,
        crate::session::default_max_sessions(),
        "the canonical replicated node ceiling must equal one worker table's \
         install cap, never a worker-count aggregate"
    );

    // Worker registration controls fan-out only; imports during early boot
    // remain bounded in shared authority and can be replayed later.
    assert_eq!(
        coordinator.synced_import_cap_for(),
        per_table_ceiling.saturating_mul(3),
        "the production 3N entry cap must stay active with zero workers"
    );

    const WORKERS: usize = 3;
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    for worker in 0..WORKERS {
        coordinator.workers.register(
            worker as u32,
            WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
            None,
        );
    }

    let entry_cap = coordinator.synced_import_cap_for();
    assert_eq!(
        entry_cap,
        per_table_ceiling.saturating_mul(3),
        "the production ENTRY cap is three times the replicated per-table \
         ceiling (local N plus peer 2N), independent of worker count"
    );
    assert_ne!(
        entry_cap,
        per_table_ceiling,
        "the ENTRY cap must account for the forward key and synthesized \
         reverse companion"
    );
}

// Early-boot imports remain bounded before worker registration; later
// registration must preserve the shared authority admitted within the cap.
#[test]
fn synced_import_cap_applies_without_workers_and_preserves_shared_authority_18687() {
    let mut coordinator = Coordinator::new();
    coordinator
        .synced_import_cap_override
        .store(1, std::sync::atomic::Ordering::Relaxed);
    seed_local_shared_rows(&coordinator, 1);

    let admitted = synced_entry_port(1000, 0);
    let admitted_key = admitted.key.clone();
    coordinator.upsert_synced_session(admitted);
    assert_eq!(
        coordinator.sessions.synced.lock().expect("shared sessions").len(),
        3,
        "one local row plus one imported forward/reverse pair fills 3N"
    );
    assert!(
        synced_generation(&coordinator, &admitted_key).is_some(),
        "within-bound early import must be authoritative without workers"
    );

    let drops_before = coordinator.synced_import_cap_drops_total();
    let rejected = synced_entry_port(2000, 0);
    let rejected_key = rejected.key.clone();
    coordinator.upsert_synced_session(rejected);
    assert!(
        synced_generation(&coordinator, &rejected_key).is_none(),
        "the first early-boot import beyond 3N must be refused"
    );
    assert_eq!(
        coordinator.synced_import_cap_drops_total(),
        drops_before + 1,
        "early-boot capacity refusal must be counted"
    );

    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands)),
        None,
    );
    assert_eq!(
        coordinator.sessions.synced.lock().expect("shared sessions").len(),
        3,
        "worker registration must preserve existing shared authority"
    );
    assert!(
        synced_generation(&coordinator, &admitted_key).is_some(),
        "an admitted early-boot import must remain available after registration"
    );
}

#[test]
fn synced_import_cap_allows_nat_changing_replacement_at_ceiling_18687() {
    let mut coordinator = Coordinator::new();
    coordinator
        .synced_import_cap_override
        .store(1, std::sync::atomic::Ordering::Relaxed);
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    register_test_worker_7209(&mut coordinator);
    seed_local_shared_rows(&coordinator, 1);

    let original = reserve6600_entry(40020, 52000);
    let forward_key = original.key.clone();
    let old_reverse_key = reverse_session_key(&forward_key, original.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(original),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coordinator.sessions.synced.lock().expect("shared sessions").len(),
        3,
        "the local row and original imported pair must fill the 3N cap"
    );

    let replacement = reserve6600_entry(40020, 52001);
    let new_reverse_key = reverse_session_key(&forward_key, replacement.decision.nat);
    assert_ne!(
        old_reverse_key,
        new_reverse_key,
        "NAT change must replace the companion key"
    );
    assert_eq!(
        coordinator.upsert_synced_session(replacement),
        SyncedImportOutcome::Applied,
        "an at-cap replacement must account for the old reverse it retires"
    );
    assert!(
        synced_generation(&coordinator, &forward_key).is_some(),
        "the replacement forward must remain authoritative"
    );
    assert!(
        synced_generation(&coordinator, &new_reverse_key).is_some(),
        "the replacement reverse must be published"
    );
    assert!(
        synced_generation(&coordinator, &old_reverse_key).is_none(),
        "the displaced reverse must be retired"
    );
    assert_eq!(
        coordinator.sessions.synced.lock().expect("shared sessions").len(),
        3,
        "replacing the companion must leave aggregate occupancy at the cap"
    );

    assert_eq!(
        coordinator.upsert_synced_session(reserve6600_entry(40021, 52002)),
        SyncedImportOutcome::RejectedCapacity,
        "a distinct new forward must still be refused at the full cap"
    );
}

// A new forward plus its reverse requires two slots. Checking only
// `synced_len >= cap` admits one entry past the aggregate bound when the map is
// at cap-1; this pins the projected-pair refusal at odd occupancy.
#[test]
fn synced_import_cap_refuses_pair_past_odd_boundary_18687() {
    let mut coordinator = Coordinator::new();
    const PER_TABLE_CEILING: u16 = 2;
    coordinator.synced_import_cap_override.store(
        PER_TABLE_CEILING as usize,
        std::sync::atomic::Ordering::Relaxed,
    );
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands)),
        None,
    );
    seed_local_shared_rows(&coordinator, 1);
    for port in 1000..1002 {
        coordinator.upsert_synced_session(synced_entry_port(port, 0));
    }
    assert_eq!(
        coordinator.sessions.synced.lock().expect("shared sessions").len(),
        5,
        "one local row plus two imported pairs leaves odd occupancy at cap-1"
    );

    let before = coordinator.synced_import_cap_drops_total();
    let rejected = synced_entry_port(2000, 0);
    let rejected_key = rejected.key.clone();
    coordinator.upsert_synced_session(rejected);
    assert!(
        synced_generation(&coordinator, &rejected_key).is_none(),
        "a pair whose projected insertion crosses the cap must be refused"
    );
    assert_eq!(
        coordinator.sessions.synced.lock().expect("shared sessions").len(),
        5,
        "refusing the pair must keep the shared map at cap-1"
    );
    assert_eq!(
        coordinator.synced_import_cap_drops_total(),
        before + 1,
        "the projected over-cap pair refusal must be counted"
    );
}


// An equal- or newer-generation upsert must apply (equality is NOT refusal).
#[test]
fn upsert_synced_session_applies_equal_and_newer_generation() {
    let coordinator = Coordinator::new();
    let key = test_key();

    coordinator.upsert_synced_session(synced_entry_with_generation(2));
    coordinator.upsert_synced_session(synced_entry_with_generation(2)); // equal — applies
    assert_eq!(synced_generation(&coordinator, &key), Some(2));
    coordinator.upsert_synced_session(synced_entry_with_generation(5)); // newer — applies
    assert_eq!(synced_generation(&coordinator, &key), Some(5));
}

// A gen-0 (legacy/local) install must apply unconditionally — the guard only
// acts when BOTH the stored and incoming generations are non-zero.
#[test]
fn upsert_synced_session_legacy_zero_generation_applies() {
    let coordinator = Coordinator::new();
    let key = test_key();
    coordinator.upsert_synced_session(synced_entry_with_generation(5));
    coordinator.upsert_synced_session(synced_entry_with_generation(0)); // legacy — applies
    assert!(
        synced_generation(&coordinator, &key).is_some(),
        "a legacy gen-0 install must apply (it overwrites the stored entry)"
    );
}

// delete_synced_session_gen refuses a strictly-older-generation delete and
// applies an equal/newer/zero one (belt-and-suspenders for helper-side
// generation-aware deletes).
#[test]
fn delete_synced_session_gen_refuses_stale_generation() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let before = coordinator.session_delete_stale_ignored_total();

    coordinator.upsert_synced_session(synced_entry_with_generation(2));

    // Stale delete (gen=1) — refused, entry survives.
    coordinator.delete_synced_session_gen(key.clone(), 1, false);
    assert!(
        synced_generation(&coordinator, &key).is_some(),
        "stale-generation delete wrongly removed the live entry"
    );
    assert_eq!(coordinator.session_delete_stale_ignored_total(), before + 1);

    // Equal-generation delete (gen=2) — applies. This is the positive control:
    // without it the test accepts a guard that refuses EVERY generation-aware
    // delete.
    coordinator.delete_synced_session_gen(key.clone(), 2, false);
    assert!(
        synced_generation(&coordinator, &key).is_none(),
        "equal-generation delete should remove the entry"
    );
    // #6819 §7: and the legitimate delete must not be counted either —
    // otherwise "refuse everything, count once" still satisfies the pair above.
    assert_eq!(
        coordinator.session_delete_stale_ignored_total(),
        before + 1,
        "an applied equal-generation delete must not bump the stale-refusal \
         counter"
    );
}

// The plain delete_synced_session (delete_gen=0) is unconditional — helper-
// local purges must always remove the entry regardless of its generation.
#[test]
fn delete_synced_session_zero_generation_is_unconditional() {
    let coordinator = Coordinator::new();
    let key = test_key();
    coordinator.upsert_synced_session(synced_entry_with_generation(9));
    coordinator.delete_synced_session(key.clone(), false);
    assert!(
        synced_generation(&coordinator, &key).is_none(),
        "a gen-0 (unconditional) delete must remove the entry"
    );
}

// ── #5154: the generation guards must survive a poisoned shared mutex ──
//
// `upsert_synced_session` read the stored entry with `.lock().ok()` and the
// map length with `.lock().map(..).unwrap_or(0)`;
// `delete_synced_session_gen` read with `.lock().ok()`. After a CONTAINED
// worker panic (#925 supervisor) poisoned `sessions.synced`, all three reads
// silently yielded "nothing stored / empty map" — so the #2170 generation
// guards never evaluated — while the WRITE half (`publish_shared_session` /
// `remove_shared_session`) went through `lock_shared_recover`, which
// `clear_poison()`s and mutates anyway. Validation and mutation applied
// OPPOSITE poison policies, so a delayed stale-generation install regressed
// the stored generation and a stale delete removed a newer live entry.
//
// The fix makes the reads RECOVER too (the #2402 / #1807 module policy), so
// the guards always evaluate against the committed map.
//
// PARENT-RED recipe: restore either read to its swallowing form — e.g.
// `let (previous_entry, synced_len) = self.sessions.synced.lock().ok()
//  .map(|s| (s.get(&entry.key).cloned(), s.len())).unwrap_or((None, 0));`
// in `upsert_synced_session`, or `.lock().ok().and_then(|s|
// s.get(&key).cloned())` in `delete_synced_session_gen`
// (userspace-dp/src/afxdp/ha/session_import.rs). Target-count = 2 read sites.

// Poison `sessions.synced` deterministically: a scoped thread panics while
// holding the lock and `join()` observes the panic (the panic is CONTAINED —
// it never unwinds into the test thread), mirroring a worker panic under the
// #925 supervisor. Every `lock_shared_recover` CLEARS poison, so each
// operation under test must be freshly poisoned.
fn poison_shared_synced(coordinator: &Coordinator) {
    let to_poison = coordinator.sessions.synced.clone();
    let poisoner = std::thread::spawn(move || {
        let _guard = to_poison.lock().expect("lock before poisoning");
        panic!("poison shared session mutex");
    })
    .join();
    assert!(poisoner.is_err(), "poisoning thread must panic");
    assert!(
        coordinator.sessions.synced.lock().is_err(),
        "shared session mutex must be poisoned"
    );
}

// Read the stored generation WITHOUT `expect()` so a still-poisoned mutex
// yields a clean assertion failure below rather than a panic in the reader.
fn synced_generation_recovered(coordinator: &Coordinator, key: &SessionKey) -> Option<u64> {
    coordinator
        .sessions
        .synced
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(key)
        .map(|entry| entry.generation)
}

#[test]
fn stale_generation_install_refused_on_poisoned_shared_mutex() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let before = coordinator.session_install_stale_ignored_total();

    coordinator.upsert_synced_session(synced_entry_with_generation(2));
    assert_eq!(synced_generation_recovered(&coordinator, &key), Some(2));

    poison_shared_synced(&coordinator);

    // Delayed stale install (gen=1) against stored gen=2. Pre-fix the poisoned
    // read returned None, the guard was skipped, and `publish_shared_session`
    // recovered the poison and OVERWROTE the entry — rolling the stored
    // generation back to 1.
    coordinator.upsert_synced_session(synced_entry_with_generation(1));
    assert_eq!(
        synced_generation_recovered(&coordinator, &key),
        Some(2),
        "a poisoned shared mutex let a stale-generation install roll the \
         stored generation back — the #2170 guard was skipped by the \
         non-recovering read while the recovering write committed it"
    );
    assert_eq!(
        coordinator.session_install_stale_ignored_total(),
        before + 1,
        "the stale install must be REFUSED and counted, not silently applied"
    );
    // #6819 §7 scope note: this test alone accepts a build that refuses EVERY
    // nonzero-generation install once the mutex has been poisoned — rejecting
    // the whole category also leaves the stored generation at 2 with the
    // counter at +1. The selectivity is controlled by
    // `current_generation_install_and_delete_still_apply_on_poisoned_shared_mutex`,
    // which asserts that newer/equal operations still APPLY across poisoning
    // AND that stale ones are still refused. The two are a pair: deleting that
    // control silently widens what this test accepts.
}

#[test]
fn stale_generation_delete_refused_on_poisoned_shared_mutex() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let before = coordinator.session_delete_stale_ignored_total();

    coordinator.upsert_synced_session(synced_entry_with_generation(2));
    assert_eq!(synced_generation_recovered(&coordinator, &key), Some(2));

    poison_shared_synced(&coordinator);

    // Stale delete (gen=1) against stored gen=2. Pre-fix the poisoned read
    // returned None, so the delete-side guard never evaluated and
    // `remove_shared_session` recovered the poison and removed the entry —
    // a stale delete killing a newer same-key replacement.
    coordinator.delete_synced_session_gen(key.clone(), 1, false);
    assert_eq!(
        synced_generation_recovered(&coordinator, &key),
        Some(2),
        "a poisoned shared mutex let a stale-generation delete remove a \
         NEWER live entry — the #2170 delete guard was skipped by the \
         non-recovering read while the recovering remove committed it"
    );
    assert_eq!(
        coordinator.session_delete_stale_ignored_total(),
        before + 1,
        "the stale delete must be REFUSED and counted, not silently applied"
    );
    // #6819 §7 scope note: as with the install variant, this test alone accepts
    // a build that refuses EVERY nonzero-generation delete after poisoning. The
    // selectivity is controlled by
    // `current_generation_install_and_delete_still_apply_on_poisoned_shared_mutex`;
    // deleting that control silently widens what this test accepts.
}

// NEGATIVE CONTROL: the fix must RECOVER the poison and keep evaluating the
// guard — not refuse everything it sees on a poisoned mutex. A current/newer
// install and an equal-generation delete must still APPLY across poisoning,
// so HA session sync keeps working after a contained worker panic. (This is
// also what rules out the "refuse the write on poison" alternative: it would
// fail every assertion here.)
#[test]
fn current_generation_install_and_delete_still_apply_on_poisoned_shared_mutex() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let stale_installs_before = coordinator.session_install_stale_ignored_total();
    let stale_deletes_before = coordinator.session_delete_stale_ignored_total();
    let recoveries_before =
        super::shared_ops::SHARED_SESSION_POISON_RECOVERIES.load(Ordering::Relaxed);

    coordinator.upsert_synced_session(synced_entry_with_generation(2));

    // Newer-generation install on a poisoned mutex — must APPLY.
    poison_shared_synced(&coordinator);
    coordinator.upsert_synced_session(synced_entry_with_generation(3));
    assert_eq!(
        synced_generation_recovered(&coordinator, &key),
        Some(3),
        "a newer-generation install must still apply after poison recovery"
    );

    // Equal-generation delete on a (re-)poisoned mutex — must APPLY.
    poison_shared_synced(&coordinator);
    coordinator.delete_synced_session_gen(key.clone(), 3, false);
    assert!(
        synced_generation_recovered(&coordinator, &key).is_none(),
        "an equal-generation delete must still remove the entry after \
         poison recovery"
    );

    // Neither legitimate operation was counted as a stale refusal.
    //
    // #6819 note on what the per-instance scoping COST here: `..._before` is now
    // always 0, because each `#[test]` owns its Coordinator. Under the previous
    // process-global scheme these were genuine moving-baseline deltas — another
    // test's refusals could make `stale_installs_before` nonzero — whereas now
    // the two assertions immediately below are literally `0 == 0`, which is also
    // what a never-incremented counter reads. Deleting the `fetch_add` bumps
    // outright leaves THIS test passing in isolation. That is determinism bought
    // at the cost of these two assertions' independence, and it is an acceptable
    // trade only because the same mutation reds four other tests in this file
    // (the two non-poison rejection tests, the two poison ones) plus
    // `refusal_counters_are_per_coordinator_not_process_global`. The family is
    // bound; this negative control is individually weak, which is normal for a
    // negative control but should not be mistaken for coverage.
    assert_eq!(
        coordinator.session_install_stale_ignored_total(),
        stale_installs_before,
        "a legitimate install must not be counted as a stale refusal"
    );
    assert_eq!(
        coordinator.session_delete_stale_ignored_total(),
        stale_deletes_before,
        "a legitimate delete must not be counted as a stale refusal"
    );

    // #6819 §7: the legs above only exercise NEWER/EQUAL operations, so on
    // their own they accept DELETING the generation guard outright — a build
    // that recovers the poison and then applies everything satisfies every
    // assertion so far, and both stale-counter expectations are just the
    // per-instance zero baseline. A negative control that accepts the removal
    // of the thing it is controlling for is not controlling anything, so the
    // selectivity of the recovery is asserted here directly: recovery must
    // keep EVALUATING the guard, not bypass it.
    let stale_key = test_key();
    coordinator.upsert_synced_session(synced_entry_with_generation(9));
    assert_eq!(
        synced_generation_recovered(&coordinator, &stale_key),
        Some(9),
        "setup: the re-seeded entry must be stored before the stale probes"
    );

    poison_shared_synced(&coordinator);
    coordinator.upsert_synced_session(synced_entry_with_generation(8));
    assert_eq!(
        synced_generation_recovered(&coordinator, &stale_key),
        Some(9),
        "poison recovery must not turn into accept-everything: a STALE \
         install is still refused after the mutex is recovered"
    );
    assert_eq!(
        coordinator.session_install_stale_ignored_total(),
        stale_installs_before + 1,
        "the stale install refused after recovery must be counted exactly once"
    );

    poison_shared_synced(&coordinator);
    coordinator.delete_synced_session_gen(stale_key.clone(), 8, false);
    assert_eq!(
        synced_generation_recovered(&coordinator, &stale_key),
        Some(9),
        "poison recovery must not turn into accept-everything: a STALE \
         delete is still refused after the mutex is recovered"
    );
    assert_eq!(
        coordinator.session_delete_stale_ignored_total(),
        stale_deletes_before + 1,
        "the stale delete refused after recovery must be counted exactly once"
    );

    // The panic that poisoned the mutex is OBSERVABLE: each recovery bumps
    // the shared counter and emits a journald line. Pre-fix the two guard
    // reads recovered nothing and logged nothing.
    //
    // This bound is >= rather than == on purpose, and it is the ONE assertion
    // in this file that is still measured against a process-global
    // (`SHARED_SESSION_POISON_RECOVERIES`, shared_ops.rs — bumped inside
    // `lock_shared_recover`, which takes only the mutex and so has no
    // per-Coordinator home to move to under #6819). A concurrent test's
    // recovery can only push the observed value UP, so a lower bound cannot
    // false-FAIL; an equality could. It can be satisfied by another test's
    // bumps, which is why the precise claims above ride on the per-instance
    // stale counters instead. `+ 4` is the number of poisonings this test
    // performs: `> before` alone passed even if a single recovery served all
    // of them.
    const POISONINGS: u64 = 4;
    assert!(
        super::shared_ops::SHARED_SESSION_POISON_RECOVERIES.load(Ordering::Relaxed)
            >= recoveries_before + POISONINGS,
        "each poisoning must be recovered and counted so the underlying worker \
         panic is not silently self-healed"
    );
}


// #2962: kicking an export for an EMPTY owner-RG set is a no-op — it must
// not consume an export sequence and the wait must drain nothing, preserving
// the pre-split early return semantics.
#[test]
fn kick_owner_rg_export_empty_set_is_noop_and_consumes_no_sequence() {
    let coordinator = Coordinator::new();
    let before = coordinator.sessions.export_seq.load(Ordering::Relaxed);
    let wait = coordinator
        .kick_owner_rg_export_unpaged(&[], 0)
        .expect("kick");
    assert_eq!(
        coordinator.sessions.export_seq.load(Ordering::Relaxed),
        before,
        "empty owner-RG export must not consume a sequence"
    );
    assert!(
        wait.wait_and_collect().expect("empty export").0.is_empty(),
        "empty owner-RG export must drain no deltas"
    );
}

// #2962: the locked KICK phase enqueues the export command (with the bumped
// sequence) to every worker and returns immediately; the lock-free wait
// completes once the worker acks. This isolates the blocking ack-wait into
// `OwnerRgExportWait::wait_and_collect`, off the global ServerState lock.
#[test]
fn kick_owner_rg_export_enqueues_command_then_wait_completes_on_ack() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    let ack = handle.session_export_ack.clone();
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);

    let wait = coordinator
        .kick_owner_rg_export_unpaged(&[1, 2], 0)
        .expect("kick");

    {
        let pending = commands.lock().expect("commands");
        assert_eq!(pending.len(), 1, "exactly one export command enqueued");
        match pending.front().expect("front") {
            WorkerCommand::ExportOwnerRGSessions {
                sequence,
                owner_rgs,
            } => {
                assert_eq!(*sequence, 1, "first export bumps the sequence to 1");
                assert_eq!(owner_rgs, &vec![1, 2], "owner-RG set propagated verbatim");
            }
            other => panic!("expected ExportOwnerRGSessions, got {other:?}"),
        }
    }

    // No real bindings, so the drain yields an empty set once the worker acks.
    ack.store(1, Ordering::Release);
    assert!(
        wait.wait_and_collect()
            .expect("export after ack")
            .0
            .is_empty(),
        "no bindings means no deltas to drain"
    );
}

// ---------------------------------------------------------------------------
// #2880: purge_remapped_tunnel_sessions must not silently swallow a failed
// lossless close-delta push. On a disconnected/saturated event stream the
// close delta cannot be queued — the local sessions are still deleted, and the
// undelivered delta MUST be recorded in the event-stream dropped-frames metric
// (error hygiene), not discarded by the old `let _ =`. The purge is
// CLEANUP-only (not a correctness boundary): a surviving stale entry is
// harmless (encap ifindex guard) and self-heals via the standby's own
// snapshot-apply purge + idle GC, so no resync is forced.
// ---------------------------------------------------------------------------

/// Install one forward synced session whose resolution carries
/// `tunnel_endpoint_id`, returning the coordinator + the session key. The
/// session is in the shared `synced` table (publish_shared_session), so the
/// purge finds it and `delete_synced_session` can remove it.
fn coordinator_with_tunnel_session(tunnel_endpoint_id: u16) -> (Coordinator, SessionKey) {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(ForwardingState::default());
    let mut decision = test_decision();
    decision.resolution.tunnel_endpoint_id = tunnel_endpoint_id;
    let key = test_key();
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
    decision,
    metadata: test_metadata(), // is_reverse = false -> emits a close delta
    leak_incarnation: 0,
    origin: SessionOrigin::ForwardFlow,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    (coordinator, key)
}

#[test]
fn purge_remapped_tunnel_sessions_records_drop_on_lossless_failure() {
    let (mut coordinator, key) = coordinator_with_tunnel_session(7);

    // Disconnected event stream: push_delta_lossless fails immediately
    // (connected = false), like a wedged/disconnected consumer. Keep `_rx`
    // alive so the channel does not also report Disconnected for an unrelated
    // reason.
    let (sender, _rx) = crate::event_stream::EventStreamSender::test_sender(false, 16);
    coordinator.event_stream = Some(sender);

    let purged = coordinator.purge_remapped_tunnel_sessions(&[7], &ForwardingState::default());

    // The local delete still happened and the count is accurate for the local
    // purge (the count is purely local; propagation failure is recorded
    // separately, not conflated).
    assert_eq!(purged, 1, "the local session is purged regardless of push");
    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .get(&key)
            .is_none(),
        "the remapped tunnel session must be deleted locally"
    );

    // FAIL-ON-REVERT: restoring `let _ = handle.push_delta_lossless(...)` (the
    // silent swallow) stops recording the drop, so this assertion goes RED —
    // the undelivered close is once again invisible (#2880).
    let dropped = coordinator
        .event_stream
        .as_ref()
        .expect("event stream")
        .stats()
        .dropped;
    assert_eq!(
        dropped, 1,
        "an undelivered lossless close delta must be recorded in the \
         event-stream dropped-frames metric, not silently swallowed"
    );
}

#[test]
fn purge_remapped_tunnel_sessions_counts_abandoned_close_suffix_18635() {
    let (mut coordinator, first_key) = coordinator_with_tunnel_session(7);
    let mut second = coordinator
        .sessions
        .synced
        .lock()
        .expect("synced")
        .get(&first_key)
        .expect("first tunnel session")
        .clone();
    let mut second_key = first_key;
    second_key.src_port = second_key.src_port.wrapping_add(1);
    second.key = second_key;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &second,
    );

    let (sender, _rx) = crate::event_stream::EventStreamSender::test_sender(false, 16);
    coordinator.event_stream = Some(sender);
    assert_eq!(
        coordinator.purge_remapped_tunnel_sessions(&[7], &ForwardingState::default()),
        2
    );

    let stats = coordinator.event_stream.as_ref().expect("event stream").stats();
    assert_eq!(stats.dropped, 2);
    assert_eq!(
        stats.session_delta_lost_close, 2,
        "the failed Close and every abandoned suffix Close are lost HA deltas"
    );
}

#[test]
fn purge_remapped_tunnel_sessions_no_drop_on_lossless_success() {
    let (mut coordinator, key) = coordinator_with_tunnel_session(7);

    // Connected event stream with a live receiver and ample capacity: the
    // lossless close-delta push SUCCEEDS, so nothing is recorded as dropped.
    let (sender, rx) = crate::event_stream::EventStreamSender::test_sender(true, 16);
    coordinator.event_stream = Some(sender);

    let purged = coordinator.purge_remapped_tunnel_sessions(&[7], &ForwardingState::default());

    assert_eq!(
        purged, 1,
        "the local session is purged and the count is correct"
    );
    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .get(&key)
            .is_none(),
        "the remapped tunnel session must be deleted locally"
    );
    // The close delta reached the consumer and nothing was dropped.
    assert!(
        rx.try_recv().is_ok(),
        "a close delta must be queued to the connected consumer"
    );
    let stats = coordinator
        .event_stream
        .as_ref()
        .expect("event stream")
        .stats();
    assert_eq!(stats.sent, 1, "the close delta must be counted as sent");
    assert_eq!(
        stats.dropped, 0,
        "no drop must be recorded when the close delta was queued losslessly"
    );
}

/// #17144: a gate-refused purge delete must not emit a Close, must not
/// release the reservation and must not be counted as purged.
/// RED pre-fix: the purge discarded the outcome, emitted the Close,
/// released the (pool, port) and returned 1.
#[test]
fn purge_gate_refusal_emits_no_close_and_releases_nothing_17144() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    register_test_worker_7209(&mut coordinator);
    let allocs = std::sync::Arc::clone(&coordinator.forwarding.iface_nat_allocators);
    let rules = coordinator.forwarding.source_nat_rules.clone();
    let entry = purge8138_entry(43000, 52100, 7);
    let key = entry.key.clone();
    assert_eq!(coordinator.upsert_synced_session(entry.clone()), SyncedImportOutcome::Applied, "fixture import must apply");
    assert!(purge8138_port_held(&allocs, &rules, 43001, 52100, 1_000), "precondition: import must hold the reservation");
    let (sender, rx) = crate::event_stream::EventStreamSender::test_sender(true, 16);
    coordinator.event_stream = Some(sender);
    let reverse_key = crate::session::reverse_session_key(&key, entry.decision.nat);
    let _held = crate::afxdp::bpf_map::global_tuple_gate().try_acquire_installs([reverse_key]).expect("test holds the contending reverse-key permit");
    let purged = coordinator.purge_remapped_tunnel_sessions(&[7], &coordinator.forwarding.clone());
    assert_eq!(purged, 0, "#17144: a refused delete must not be counted as purged");
    assert!(synced6600_contains(&coordinator, &key), "#17144: a refused delete must leave the shared session in place");
    assert!(rx.try_recv().is_err(), "#17144: a refused delete must emit no Close delta");
    assert!(purge8138_port_held(&allocs, &rules, 43002, 52100, 2_000), "#17144: a refused delete must not release the reservation");
    assert_eq!(coordinator.tunnel_purge_reservations_released_total(), 0, "#17144: nothing was freed");
    assert_eq!(coordinator.tunnel_purge_delete_refused_total(), 1, "#17144: the refused purge delete must be counted");
    drop(_held);
    let purged2 = coordinator.purge_remapped_tunnel_sessions(&[7], &coordinator.forwarding.clone());
    assert_eq!(purged2, 1, "the next purge must retry and apply the delete");
    assert!(!synced6600_contains(&coordinator, &key));
    assert!(rx.try_recv().is_ok(), "the retried purge must emit its Close");
}

/// #14303: a PPTP session that reaches the standby only via bulk export must
/// carry its call-id pair, or the import gate withholds it as
/// `pptp-call-ids-not-carried` — the #13965 failure surviving on the resync
/// path. The shared entry carries the verified pair from import, and the
/// bulk export stamps it instead of the hardcoded 0.
///
/// FAIL-ON-REVERT: restore `pptp_call_ids: 0` in `snapshot_all_sessions_export`
/// (or stop carrying the pair on the shared entry at import) and the exported
/// delta reads 0, so the peer import assertion below fails.
#[test]
fn bulk_exported_pptp_session_carries_its_call_id_pair_14303() {
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let dst = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let call = crate::session::pptp::PptpCall::new(src, 0x1111, dst, 0x2222);
    let expected = call.to_wire_call_ids();

    // The peer record as it arrives: a PPTP GRE session carrying its pair.
    let req = crate::SessionSyncRequest {
        operation: "upsert".to_string(),
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_GRE,
        src_ip: src.to_string(),
        dst_ip: dst.to_string(),
        tunnel_discriminator: crate::session::TunnelDiscriminator::Pptp(call.handle()).to_wire(),
        pptp_call_ids: expected,
        egress_ifindex: 12,
        owner_rg_id: 1,
        ..crate::SessionSyncRequest::default()
    };
    let zones = rustc_hash::FxHashMap::default();
    let entry = crate::server::helpers::build_synced_session_entry(&req, &zones, 0)
        .expect("a PPTP record carrying its pair must import");
    assert_eq!(
        entry.pptp_call_ids, expected,
        "import must retain the pair on the shared entry"
    );

    // Publish it as a locally-owned forward session on an active RG, the
    // population the bulk export walks.
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    let mut entry = entry;
    entry.origin = SessionOrigin::ForwardFlow;
    entry.metadata.owner_rg_id = 1;
    entry.metadata.fabric_ingress = false;
    entry.decision.resolution.disposition = ForwardingDisposition::ForwardCandidate;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("activate RG 1");
    let (sender, _rx) = crate::event_stream::EventStreamSender::test_sender(true, 16);
    coordinator.event_stream = Some(sender);

    let export = coordinator
        .snapshot_all_sessions_export()
        .expect("bulk export");
    let deltas = export.deltas_for_test();
    assert_eq!(deltas.len(), 1, "the PPTP forward session must be exported");
    assert_eq!(
        deltas[0].pptp_call_ids, expected,
        "bulk export must stamp the call-id pair, not 0, or the standby withholds the session"
    );

    // The exported delta, re-encoded as the peer's sync request, must import
    // instead of being withheld.
    let mut peer_req = req.clone();
    peer_req.pptp_call_ids = deltas[0].pptp_call_ids;
    let imported = crate::server::helpers::build_synced_session_entry(&peer_req, &zones, 0)
        .expect("the bulk-exported PPTP session must import on the peer");
    assert_eq!(
        imported.key.discriminator,
        crate::session::TunnelDiscriminator::Pptp(call.handle())
    );
}

/// #18635: `AllSessionsExport` produces non-incremental full-resync Opens.
/// A failed enqueue from the real producer must not arm incremental HA loss.
///
/// FAIL-ON-REVERT: removing the `bulk_resync` stamp in
/// `snapshot_all_sessions_export` makes the failed Open increment the loss
/// counter, so this test fails.
#[test]
fn all_sessions_full_resync_loss_is_not_counted_as_incremental_ha_loss_18635() {
    let (mut coordinator, _) = coordinator_with_tunnel_session(7);
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("activate RG 1");

    // A disconnected sender makes the actual AllSessionsExport push fail
    // immediately while retaining its receiver, independent of channel-close.
    let (sender, _rx) = crate::event_stream::EventStreamSender::test_sender(false, 16);
    coordinator.event_stream = Some(sender);
    let export = coordinator
        .snapshot_all_sessions_export()
        .expect("snapshot full-resync export");
    assert_eq!(export.deltas_for_test().len(), 1, "fixture must export one Open");
    assert!(
        export.deltas_for_test()[0].bulk_resync,
        "AllSessionsExport Open must be marked as bulk"
    );
    assert!(export.push().is_err(), "disconnected full-resync enqueue must fail");

    let stats = coordinator
        .event_stream
        .as_ref()
        .expect("event stream")
        .stats();
    assert_eq!(
        (
            stats.session_delta_lost_open,
            stats.session_delta_lost_close,
            stats.session_delta_lost_update,
        ),
        (0, 0, 0),
        "bulk FullResync failure must not be counted as incremental HA delta loss"
    );
}

/// #16217 (export stamp, change 1): the coordinator bulk snapshot
/// must export `tcp_handshake_state = Established` for a tuple whose
/// own shared row still reads HandshakePending when node-wide
/// completion evidence holds over the shared maps — here the
/// serving worker's actual reverse packet count stamped onto the
/// reverse companion row. Fail-closed control: a synthesized
/// companion with `rev_packets = 0` stamps nothing.
///
/// MUTATION: drop the `evidence_for` stamp in
/// `snapshot_all_sessions_export` and the stamped arm exports the
/// pending wire, failing its assertion.
#[test]
fn bulk_export_stamps_established_on_shared_reverse_count_16217() {
    let pending = crate::session::TcpHandshakeState::HandshakePending.to_wire();
    let established = crate::session::TcpHandshakeState::Established.to_wire();
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());

    let mk = |port: u16, rev_packets: u64, reverse: bool| {
        let mut entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key: test_key(),
        decision: test_decision(),
        metadata: test_metadata(),
        leak_incarnation: 0,
        origin: SessionOrigin::ForwardFlow,
        protocol: PROTO_TCP,
        tcp_flags: 0,
        generation: 0,
        session_id: 0x16217,
            tcp_close_class: 0,
            tcp_handshake_state: pending,
            rev_packets,
            fwd_packets: 0,
            pptp_call_ids: 0,
        persistent_lease_hold: None,
            source_nat_static: None,
        };
        entry.key.src_port = port;
        entry.metadata.owner_rg_id = 1;
        entry.metadata.fabric_ingress = false;
        entry.metadata.is_reverse = reverse;
        entry.decision.resolution.disposition = ForwardingDisposition::ForwardCandidate;
        entry
    };
    let publish = |coordinator: &Coordinator, entry: &SyncedSessionEntry| {
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            entry,
        );
    };
    // Stamped tuple: pending forward + reverse companion carrying an
    // actual reverse count (serving worker's snapshot).
    publish(&coordinator, &mk(55201, 0, false));
    let mut rev = mk(55201, 9, true);
    rev.key = crate::session::reverse_session_key(&rev.key, rev.decision.nat);
    publish(&coordinator, &rev);
    // Control tuple: pending forward + synthesized companion (0).
    publish(&coordinator, &mk(55202, 0, false));
    let mut rev0 = mk(55202, 0, true);
    rev0.key = crate::session::reverse_session_key(&rev0.key, rev0.decision.nat);
    publish(&coordinator, &rev0);
    // Cross-VRF control (fold B2): pending forward + a same-5-tuple
    // reverse companion in routing_domain 7 carrying a real count
    // must NOT stamp the domain-0 row Established.
    publish(&coordinator, &mk(55203, 0, false));
    let mut rev7 = mk(55203, 9, true);
    rev7.key = crate::session::reverse_session_key(&rev7.key, rev7.decision.nat);
    rev7.key.routing_domain = 7;
    publish(&coordinator, &rev7);

    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("activate RG 1");
    let (sender, _rx) = crate::event_stream::EventStreamSender::test_sender(true, 16);
    coordinator.event_stream = Some(sender);
    let export = coordinator
        .snapshot_all_sessions_export()
        .expect("bulk export");
    let deltas = export.deltas_for_test();
    let by_port: std::collections::BTreeMap<u16, &crate::session::SessionDelta> =
        deltas.iter().map(|d| (d.key.src_port, d)).collect();
    assert_eq!(
        by_port[&55201].tcp_handshake_state, established,
        "#16217: bulk export must stamp Established on actual reverse count"
    );
    assert_eq!(
        by_port[&55202].tcp_handshake_state, pending,
        "#16217: synthesized companion (count 0) must not stamp"
    );
    assert_eq!(
        by_port[&55203].tcp_handshake_state, pending,
        "#16217 B2: cross-VRF reverse count must not stamp the domain-0 row"
    );
}
/// #14960 (D26-04): the coordinator bulk export on peer connect must mirror
/// the owner-RG export's admission set and per-session stamps, not its own
/// narrower ad-hoc filter. The pre-fix snapshot (a) stamped
/// `fabric_redirect_sync: true` unconditionally, so a plain ForwardCandidate
/// was encoded with FLAG_FABRIC_REDIRECT and took the Go fabric-redirect
/// ownership branch, (b) zeroed `session_id` although the shared entry now
/// carries the originating node's stable id, (c) dropped every peer-synced
/// (SyncImport) row — exactly the failover population that survives a
/// demotion — plus fabric-ingress and NoRoute/MissingNeighbor rows the
/// owner-RG walk retains, and (d) leaked node-local TunOrigin forwards,
/// which must never cross HA (#10038).
///
/// FAIL-ON-REVERT: restoring any one of the pre-fix predicates/stamps in
/// `snapshot_all_sessions_export` (unconditional fabric flag, `session_id:
/// 0`, `is_peer_synced` skip, fabric-ingress skip, the two-disposition
/// allowlist, or the missing TunOrigin/seed exclusion) turns the matching
/// assertion below RED.
#[test]
fn bulk_export_preserves_fabric_flag_session_id_and_failover_sessions_14960() {
    const STABLE_ID: u64 = 0x14960;
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());

    let base = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::ForwardFlow,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: STABLE_ID,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    let publish = |mut entry: SyncedSessionEntry, port: u16| {

        entry.key.src_port = port;
        // test_metadata() is fabric-ingress by default; plain rows clear it,
        // fabric-ingress rows keep it, so both legs are exercised as-is.
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &entry,
        );
    };

    // (1) Legitimate control: plain ForwardCandidate, locally originated,
    // owner RG 0 (the `owner_rg_id == 0` arm the old code also exported).
    let mut plain = base.clone();
    plain.metadata.owner_rg_id = 0;
    plain.metadata.fabric_ingress = false;
    publish(plain, 55101);

    // (2) Failover survivor: peer-synced import on active RG 1 — demoted
    // rows are retagged SyncImport by demote_shared_owner_rgs, so this is
    // the population a rejoining peer must be sent.
    let mut failover = base.clone();
    failover.origin = SessionOrigin::SyncImport;
    failover.metadata.owner_rg_id = 1;
    failover.metadata.fabric_ingress = false;
    publish(failover, 55102);

    // (3) Fabric-ingress authoritative row on RG 1 (owner-RG walk includes
    // these; only the coordinator snapshot skipped them).
    let mut fabric_ingress = base.clone();
    fabric_ingress.metadata.owner_rg_id = 1;
    publish(fabric_ingress, 55103);

    // (4) Unresolved rows the owner-RG export retains (#10790).
    for (port, disposition) in [
        (55104, ForwardingDisposition::NoRoute),
        (55105, ForwardingDisposition::MissingNeighbor),
    ] {
        let mut unresolved = base.clone();
        unresolved.metadata.owner_rg_id = 1;
        unresolved.metadata.fabric_ingress = false;
        unresolved.decision.resolution.disposition = disposition;
        publish(unresolved, port);
    }

    // (5) A genuine FabricRedirect row: its flag must survive as true.
    let mut redirect = base.clone();
    redirect.metadata.owner_rg_id = 1;
    redirect.metadata.fabric_ingress = false;
    redirect.decision.resolution.disposition = ForwardingDisposition::FabricRedirect;
    publish(redirect, 55106);

    // (6) Node-local rows that must NEVER cross HA: TunOrigin (#10038) and
    // transient punt seeds (#7770). Both are ForwardCandidate on RG 1, so
    // only the origin gate keeps them out.
    for (port, origin) in [
        (55107, SessionOrigin::TunOrigin),
        (55108, SessionOrigin::FabricPuntSeed),
    ] {
        let mut local = base.clone();
        local.origin = origin;
        local.metadata.owner_rg_id = 1;
        local.metadata.fabric_ingress = false;
        publish(local, port);
    }

    // (7) Named controls that stay excluded: a reverse companion and a
    // terminal PolicyDenied row.
    let mut reverse = base.clone();
    reverse.metadata.owner_rg_id = 1;
    reverse.metadata.fabric_ingress = false;
    reverse.metadata.is_reverse = true;
    publish(reverse, 55109);
    let mut denied = base.clone();
    denied.metadata.owner_rg_id = 1;
    denied.metadata.fabric_ingress = false;
    denied.decision.resolution.disposition = ForwardingDisposition::PolicyDenied;
    publish(denied, 55110);

    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("activate RG 1");
    let (sender, _rx) = crate::event_stream::EventStreamSender::test_sender(true, 64);
    coordinator.event_stream = Some(sender);

    let export = coordinator
        .snapshot_all_sessions_export()
        .expect("bulk export");
    let deltas = export.deltas_for_test();
    let by_port: std::collections::BTreeMap<u16, &crate::session::SessionDelta> =
        deltas.iter().map(|d| (d.key.src_port, d)).collect();

    assert_eq!(
        deltas.len(),
        6,
        "bulk export must retain exactly the owner-RG-visible forward set \
         (plain, failover, fabric-ingress, NoRoute, MissingNeighbor, \
         FabricRedirect); got ports {:?}",
        by_port.keys().collect::<Vec<_>>()
    );
    for port in [55101u16, 55102, 55103, 55104, 55105, 55106] {
        let delta = by_port
            .get(&port)
            .unwrap_or_else(|| panic!("port {port} must survive the bulk export (#14960)"));
        assert_eq!(
            delta.session_id, STABLE_ID,
            "port {port}: bulk export must carry the shared entry's stable \
             session_id, not 0, or the peer mints a divergent RT_FLOW id"
        );
    }
    assert!(
        !by_port[&55101].fabric_redirect_sync,
        "plain ForwardCandidate must not be stamped fabric-redirect: the \
         unconditional true encoded FLAG_FABRIC_REDIRECT for every row and \
         routed plain sessions through the Go fabric-redirect ownership \
         branch (#14960)"
    );
    assert!(
        by_port[&55106].fabric_redirect_sync,
        "a genuine FabricRedirect row must keep its fabric-redirect flag"
    );
    for port in [55107u16, 55108, 55109, 55110] {
        assert!(
            !by_port.contains_key(&port),
            "port {port} (TunOrigin / punt seed / reverse / PolicyDenied) \
             must stay out of the bulk export"
        );
    }
}

/// #17122 (R4-Q05-02): the shared-entry -> `SessionDelta` mapping is
/// written ONCE (`SessionDelta::from_shared`); the HA bulk export
/// (Open) and the tunnel-remap purge (Close) both go through it. This
/// cell builds a `SyncedSessionEntry` with every carried field
/// non-default (tunnel id 7, non-zero counters, `Some(true)` SNAT,
/// FabricRedirect disposition) and asserts both production paths
/// carry each value — the regression shape of #14303
/// (`pptp_call_ids: 0` in both hand-written literals) and #14960
/// (`fabric_redirect_sync: true` + `session_id: 0` in the bulk
/// literal), which a per-site literal could silently reintroduce.
///
/// The purge Close encodes ONLY key/owner RG/close_flags/zones/
/// purge_retirement/ingress identity on the wire (`encode_delta_frame`
/// Close branch) — counters, session_id, pptp_call_ids and
/// source_nat_static are not serialized there — so the purge leg
/// pins the delta-level fields at the production push seam
/// (`push_purge_close_deltas` input) and the Close frame bytes at the
/// channel receiver. Asserting only the wire bytes would miss exactly
/// the hand-literal revert this cell exists to catch.
///
/// FAIL-ON-REVERT: restore either hand-written literal (or zero any
/// carried field in `from_shared`) and the matching assertion below
/// goes RED. The purge's two deliberate overrides
/// (`source_nat_static: None`, `fabric_redirect_sync: false`) are
/// pinned as the ONLY divergences between the two deltas.
#[test]
fn from_shared_carries_every_shared_field_on_bulk_open_and_purge_close_17122() {
    const SESSION_ID: u64 = 0x17122;
    const PPTP_PAIR: u64 = 0x1111_2222_3333_4444;
    let close_class = crate::session::TcpCloseClass::Closing.to_wire();
    let handshake = crate::session::TcpHandshakeState::HandshakePending.to_wire();

    let mut entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
        decision: test_decision(),
        metadata: test_metadata(),
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 0,
        session_id: SESSION_ID,
        tcp_close_class: close_class,
        tcp_handshake_state: handshake,
        rev_packets: 7,
        fwd_packets: 11,
        pptp_call_ids: PPTP_PAIR,
        persistent_lease_hold: None,
        source_nat_static: Some(true),
    };
    entry.metadata.owner_rg_id = 1;
    entry.metadata.fabric_ingress = false;
    entry.decision.resolution.disposition = ForwardingDisposition::FabricRedirect;
    entry.decision.resolution.tunnel_endpoint_id = 7;

    // (a) Bulk-export Open, through the production snapshot path.
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("activate RG 1");
    let (sender, _rx) = crate::event_stream::EventStreamSender::test_sender(true, 16);
    coordinator.event_stream = Some(sender);
    let export = coordinator
        .snapshot_all_sessions_export()
        .expect("bulk export");
    let open = export
        .deltas_for_test()
        .first()
        .expect("the FabricRedirect forward row must be bulk-exported")
        .clone();
    // (b) Purge Close, through the production purge. A fresh
    // coordinator is seeded with the SAME non-default entry (tunnel
    // id 7, counters 11/7, `Some(true)` SNAT, FabricRedirect) and
    // `purge_remapped_tunnel_sessions(&[7], ..)` drives it. The purge
    // Close builder is not separately observable: the wire frame
    // encodes only key/owner RG/flags/zones/retirement/ingress (see
    // the doc comment), so the delta handed to the lossless push is
    // captured thread-locally at `push_purge_close_deltas` and the
    // encoded Close frame is read from the channel receiver. Both
    // must carry every non-wire field the hand-written literal used
    // to zero (counters, session_id, pptp_call_ids) plus the two
    // deliberate overrides; the frame pins the wire-visible subset.
    let mut purge_coordinator = Coordinator::new();
    purge_coordinator.set_forwarding_for_test(ForwardingState::default());
    publish_shared_session(
        &purge_coordinator.sessions.synced,
        &purge_coordinator.sessions.nat,
        &purge_coordinator.sessions.forward_wire,
        &purge_coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    let (purge_sender, purge_rx) =
        crate::event_stream::EventStreamSender::test_sender(true, 16);
    purge_coordinator.event_stream = Some(purge_sender);
    let capture = super::ha::tunnel_purge::PurgeCloseDeltaCaptureForTest::start();
    let purged =
        purge_coordinator.purge_remapped_tunnel_sessions(&[7], &ForwardingState::default());
    let captured = capture.take();
    assert_eq!(purged, 1, "purge must remove the tunnel-id-7 row");
    assert!(
        purge_coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .get(&entry.key)
            .is_none(),
        "purge must delete the shared row locally"
    );
    let close = captured
        .first()
        .expect("purge must hand exactly one Close delta to the lossless push")
        .clone();
    assert_eq!(
        captured.len(),
        1,
        "purge must hand exactly one Close delta to the lossless push"
    );
    // The Close frame on the channel: type-2, carrying the entry key,
    // owner RG and FLAG_FABRIC_REDIRECT (close_flags ORs the
    // FabricRedirect disposition even though the delta's
    // fabric_redirect_sync override is false at the struct level).
    let frame = purge_rx
        .try_recv()
        .expect("purge Close frame must reach the connected consumer");
    let bytes = frame.as_bytes();
    assert_eq!(bytes[4], 2, "purge frame must be MSG_SESSION_CLOSE (2)");
    assert_eq!(bytes[16], 4, "close payload: AddrFamily v4");
    assert_eq!(bytes[17], entry.key.protocol, "close payload: protocol");
    assert_eq!(
        u16::from_le_bytes([bytes[18], bytes[19]]),
        entry.key.src_port,
        "close payload: src port"
    );
    assert_eq!(
        u16::from_le_bytes([bytes[20], bytes[21]]),
        entry.key.dst_port,
        "close payload: dst port"
    );
    assert_eq!(
        &bytes[22..26],
        &[10, 0, 61, 102],
        "close payload: src ip (test_key)"
    );
    assert_eq!(
        &bytes[26..30],
        &[172, 16, 80, 200],
        "close payload: dst ip (test_key)"
    );
    assert_eq!(
        i32::from_le_bytes(bytes[30..34].try_into().unwrap()),
        entry.metadata.owner_rg_id as i32,
        "close payload: owner RG"
    );
    assert_eq!(
        bytes[34] & 1,
        1,
        "close flags: FLAG_FABRIC_REDIRECT (disposition OR, so the \
         struct-level false override does not clear it on the wire)"
    );
    assert_eq!(bytes[34] & 2, 0, "close flags: fabric_ingress false");
    assert_eq!(
        u16::from_le_bytes([bytes[35], bytes[36]]),
        entry.metadata.ingress_zone as u16,
        "close payload: ingress zone"
    );
    assert_eq!(
        u16::from_le_bytes([bytes[37], bytes[38]]),
        entry.metadata.egress_zone as u16,
        "close payload: egress zone"
    );
    assert_eq!(
        bytes[51], 0,
        "close payload: purge_retirement marker must stay 0"
    );
    assert_eq!(
        u32::from_le_bytes(bytes[52..56].try_into().unwrap()),
        entry.metadata.ingress_ifindex,
        "close payload: ingress ifindex"
    );
    assert_eq!(
        u16::from_le_bytes([bytes[56], bytes[57]]),
        entry.metadata.ingress_vlan_id,
        "close payload: ingress VLAN"
    );

    // Every field the shared entry owns, on BOTH deltas.
    for (name, delta) in [("open", &open), ("close", &close)] {
        assert_eq!(delta.key, entry.key, "{name}: key");
        assert_eq!(delta.decision, entry.decision, "{name}: decision");
        assert_eq!(delta.metadata, entry.metadata, "{name}: metadata");
        assert_eq!(delta.origin, entry.origin, "{name}: origin");
        assert_eq!(
            delta.session_id, SESSION_ID,
            "{name}: session_id (#14960 regression shape)"
        );
        assert_eq!(
            delta.pptp_call_ids, PPTP_PAIR,
            "{name}: pptp_call_ids (#14303 regression shape)"
        );
        assert_eq!(delta.tcp_close_class, close_class, "{name}: tcp_close_class");
        // tcp_handshake_state is asserted per-delta below: the bulk
        // Open restamps it from node-wide completion evidence (#16217)
        // — publish_shared_session synthesizes a reverse companion
        // carrying this row's snapshotted rev_packets (7 > 0), so the
        // Open reads Established while the purge Close keeps the
        // entry's own wire.
        assert_eq!(delta.counters.fwd_packets, 11, "{name}: fwd_packets");
        assert_eq!(delta.counters.rev_packets, 7, "{name}: rev_packets");
        assert_eq!(delta.counters.fwd_bytes, 0, "{name}: fwd_bytes (not snapshotted)");
        assert_eq!(delta.counters.rev_bytes, 0, "{name}: rev_bytes (not snapshotted)");
        // No-local-snapshot defaults, set once in `from_shared`.
        assert_eq!(
            delta.provenance,
            crate::session::ExportProvenance::Incremental,
            "{name}: provenance"
        );
        assert_eq!(delta.bulk_resync, name == "open", "{name}: bulk_resync");
        assert!(!delta.is_admission, "{name}: is_admission");
        assert_eq!(delta.policy_generation, 0, "{name}: policy_generation");
        assert!(!delta.purge_retirement, "{name}: purge_retirement");
        assert_eq!(delta.created_ns, 0, "{name}: created_ns");
        assert_eq!(delta.last_seen_ns, 0, "{name}: last_seen_ns");
        assert_eq!(delta.observed_tos, 0, "{name}: observed_tos");
        assert_eq!(delta.observed_tcp_flags, 0, "{name}: observed_tcp_flags");
    }
    assert_eq!(open.kind, crate::session::SessionDeltaKind::Open);
    assert_eq!(close.kind, crate::session::SessionDeltaKind::Close);
    assert_eq!(
        close.tcp_handshake_state, handshake,
        "purge Close must carry the entry's own handshake wire"
    );
    assert_eq!(
        open.tcp_handshake_state,
        crate::session::TcpHandshakeState::Established.to_wire(),
        "bulk Open restamps Established on the synthesized companion's \
         snapshotted rev_packets (#16217)"
    );

    // The disposition-derived flag: true on the Open (FabricRedirect
    // row), and the purge's deliberate override forces it false on the
    // Close even for the same row.
    assert!(
        open.fabric_redirect_sync,
        "FabricRedirect disposition must derive fabric_redirect_sync on the Open (#14960)"
    );
    assert!(
        !close.fabric_redirect_sync,
        "purge Close must keep its deliberate fabric_redirect_sync: false override"
    );
    // source_nat_static: carried on the Open, deliberately dropped on
    // the purge Close.
    assert_eq!(
        open.source_nat_static,
        Some(true),
        "bulk Open must carry the entry's source-NAT provenance"
    );
    assert_eq!(
        close.source_nat_static, None,
        "purge Close must keep its deliberate source_nat_static: None override"
    );
}

#[test]
fn drain_export_deltas_from_workers_is_fair_across_workers_9856() {
    use crate::afxdp::binding_state::ExportBufferState;
    // #9856: migrated from `drain_session_deltas_from_live_is_fair_across_bindings`
    // (#5290/#9344): the fair rotating-cursor drain now serves per-worker
    // export buffers instead of per-binding RPC buffers. Same contract —
    // a capped budget spreads across every buffer, not handed whole to the
    // first. (The old cell's `more` half moved to the paging integration
    // cell: `more` is decided by the collect loop now, not the helper.)
    let buffers: Vec<Arc<ExportBufferState>> = (0..3)
        .map(|_| {
            let b = Arc::new(ExportBufferState::new());
            for _ in 0..40 {
                b.push_export_open(9, SessionDeltaInfo::default())
                    .expect("fixture fits");
            }
            b
        })
        .collect();

    let (drained, cursor) = drain_export_deltas_from_workers(&buffers, 9, 30, 0); // quantum 10
    assert_eq!(
        drained.len(),
        30,
        "capped export returns exactly the budget"
    );
    // Cursor wrapped back to 0 after serving all three (10 each).
    assert_eq!(cursor % 3, 0, "cursor rotated through every buffer");

    for (i, b) in buffers.iter().enumerate() {
        let residual = b.drain_export(usize::MAX).len();
        assert_eq!(
            residual, 30,
            "buffer {i} must have been served an equal 10-delta quantum, \
             leaving 30 — a whole-budget-first export would not"
        );
    }
}

// ---------------------------------------------------------------------------
// #6652 / #6653 / #6654 — non-recovering locks on the shared-session surfaces.
//
// The module policy is to RECOVER from poison: `lock_shared_recover` keeps the
// committed map, clears the poison, counts and logs. Publish, lookup, remove
// and prewarm all follow it. Six production sites did not, and each applied
// the opposite policy in its own way:
//
//   coordinator/mod.rs  snapshot_shared_session_entries  -> empty vec  (#6652)
//   coordinator/mod.rs  teardown clears x3               -> skip       (#6653)
//   types/mod.rs        owner-RG index clears x4         -> skip       (#6653)
//   ha/export.rs        bulk export                      -> refuse     (#6654)
//   ha/tunnel_purge.rs  #1873 R-D remap purge            -> return 0   (sweep)
//   ha/state.rs         RG-activation log line           -> report 0   (sweep)
//
// The last two are NOT named by any of the three issues. They were found by
// sweeping the PREDICATE ("every production access to a shared-session surface
// recovers") rather than the three cited call sites, and the tunnel-purge one
// is arguably the most severe of the six: on poison the #1873 R-D purge
// silently does nothing, leaving a live session to re-resolve a remapped
// tunnel_endpoint_id into the WRONG tunnel.
//
// What makes these bugs rather than style is the NONDETERMINISM. Every
// recovering path CLEARS the poison, so the poisoned window closes the instant
// any of them runs. Whether a reconcile preserved state, a teardown left a
// surface populated, or an export was refused therefore depended on which
// thread happened to lock first.

// poison_mutex poisons any shared mutex the same way poison_shared_synced does
// — a scoped thread panics while holding it, and join() contains the panic —
// so the teardown probe can poison the sibling maps and the owner-RG indexes,
// not just `synced`.
fn poison_mutex<T: Send + 'static>(m: &Arc<Mutex<T>>) {
    let to_poison = m.clone();
    let poisoner = std::thread::spawn(move || {
        let _guard = to_poison.lock().expect("lock before poisoning");
        panic!("poison shared mutex");
    })
    .join();
    assert!(poisoner.is_err(), "poisoning thread must panic");
    assert!(m.lock().is_err(), "mutex must be poisoned");
}

// #6652: the reconcile snapshot read `.lock().map(..).unwrap_or_default()`, so
// a poisoned mutex yielded an EMPTY vector that the reconcile path then
// preserved as "the sessions to bring back". stop_inner(false) replaced the
// workers and bring-up replayed nothing, while the shared map still held them.
//
// RED-on-revert: restore
//   self.sessions.synced.lock().map(|s| s.values().cloned().collect()).unwrap_or_default()
// in snapshot_shared_session_entries and this reads 0 entries.
#[test]
fn reconcile_snapshot_replays_sessions_on_poisoned_shared_mutex_6652() {
    let coordinator = Coordinator::new();
    coordinator.upsert_synced_session(synced_entry_with_generation(1));

    let committed = coordinator.snapshot_shared_session_entries().len();
    assert!(
        committed > 0,
        "fixture broken: nothing committed to the shared map, so a poisoned \
         read returning 0 would be indistinguishable from a correct one"
    );

    poison_shared_synced(&coordinator);

    let snapshot = coordinator.snapshot_shared_session_entries();
    assert_eq!(
        snapshot.len(),
        committed,
        "a poisoned shared mutex made the reconcile snapshot yield ZERO sessions \
         to replay. The map still holds them, so bring-up would rebuild the worker \
         tables empty and silently lose every synced session across a reconcile \
         that crossed a contained worker panic (#6652)"
    );
}

// #6653: teardown skipped a poisoned surface, so it left some maps/indexes
// full and others empty. The asymmetry is what makes it worse than a leak:
// teardown is supposed to leave EVERY surface empty, and poison made it leave
// them inconsistently empty — a state no later code is written to expect. On
// the next start lookups resolve stale sessions, and the survivors still count
// toward the #5674 aggregate admission ceiling, refusing legitimate imports.
//
// Every surface is poisoned, so the probe cannot pass by having recovered only
// the one the fixture happened to touch first.
//
// RED-on-revert: restore any `if let Ok(mut x) = <surface>.lock() { x.clear() }`
// in stop_inner or SharedSessionOwnerRgIndexes::clear and that surface is named.
#[test]
fn full_teardown_clears_every_shared_surface_on_poisoned_mutexes_6653() {
    let mut coordinator = Coordinator::new();
    let key = test_key();
    let entry = synced_entry_with_generation(1);

    // Seed all three maps and all four indexes DIRECTLY rather than through an
    // install API: the property under test is teardown's, and routing through
    // whichever API happens to populate which surface would make the coverage
    // depend on that API rather than on teardown.
    coordinator
        .sessions
        .synced
        .insert(key.clone(), entry.clone());
    for map in [
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
    ] {
        map.lock()
            .expect("seed map")
            .insert(key.clone(), entry.clone());
    }
    let indexes = &coordinator.sessions.owner_rg_indexes;
    for index in [
        &indexes.sessions,
        &indexes.nat_sessions,
        &indexes.forward_wire_sessions,
        &indexes.reverse_prewarm_sessions,
    ] {
        index
            .lock()
            .expect("seed index")
            .entry(1)
            .or_default()
            .insert(key.clone());
    }

    coordinator.sessions.synced.poison_all_shards_for_test();
    poison_mutex(&coordinator.sessions.nat);
    poison_mutex(&coordinator.sessions.forward_wire);
    poison_mutex(&indexes.sessions);
    poison_mutex(&indexes.nat_sessions);
    poison_mutex(&indexes.forward_wire_sessions);
    poison_mutex(&indexes.reverse_prewarm_sessions);

    coordinator.stop_inner(true);

    let indexes = &coordinator.sessions.owner_rg_indexes;
    for (name, len) in [
        (
            "sessions.synced",
            coordinator.sessions.synced.lock_recover_for_test().len(),
        ),
        ("sessions.nat", recovered_len(&coordinator.sessions.nat)),
        (
            "sessions.forward_wire",
            recovered_len(&coordinator.sessions.forward_wire),
        ),
        (
            "owner_rg_indexes.sessions",
            recovered_len(&indexes.sessions),
        ),
        (
            "owner_rg_indexes.nat_sessions",
            recovered_len(&indexes.nat_sessions),
        ),
        (
            "owner_rg_indexes.forward_wire_sessions",
            recovered_len(&indexes.forward_wire_sessions),
        ),
        (
            "owner_rg_indexes.reverse_prewarm_sessions",
            recovered_len(&indexes.reverse_prewarm_sessions),
        ),
    ] {
        assert_eq!(
            len, 0,
            "full teardown left {name} populated because its mutex was poisoned. \
             Teardown must empty EVERY shared surface — a poisoned one that \
             survives leaves the maps and the indexes that mirror them torn \
             apart, so the next start resolves stale sessions and they consume \
             the #5674 admission ceiling (#6653)"
        );
    }
}

// recovered_len reads a length WITHOUT expect() so a still-poisoned mutex
// yields a clean assertion failure rather than panicking inside the reader.
fn recovered_len<K, V>(m: &Arc<Mutex<FastMap<K, V>>>) -> usize {
    m.lock().unwrap_or_else(|p| p.into_inner()).len()
}

// #6654: bulk export returned Err("shared sessions lock poisoned") instead of
// recovering, so the refusal fired purely on interleaving. End-to-end loss was
// bounded (pkg/daemon/daemon_ha_sync.go falls back to the authoritative
// BulkSync), which is why it is the nondeterministic refusal itself that is
// the defect, not a loss of sync.
//
// RED-on-revert: restore `.lock().map_err(|_| "shared sessions lock poisoned")`
// in snapshot_all_sessions_export and this gets that Err back.
#[test]
fn bulk_export_succeeds_on_poisoned_shared_mutex_6654() {
    let mut coordinator = Coordinator::new();
    coordinator.upsert_synced_session(synced_entry_with_generation(1));

    // An event stream must exist or the export short-circuits on "event stream
    // not started" BEFORE reaching the lock — the fixture would then pass
    // against the unfixed code for the wrong reason.
    let (sender, _rx) = crate::event_stream::EventStreamSender::test_sender(false, 16);
    coordinator.event_stream = Some(sender);
    assert!(
        coordinator.snapshot_all_sessions_export().is_ok(),
        "fixture broken: the export already fails before the poisoned lock is reached"
    );

    poison_shared_synced(&coordinator);

    match coordinator.snapshot_all_sessions_export() {
        Ok(_) => {}
        Err(e) => panic!(
            "bulk session export REFUSED on a poisoned shared mutex: {e}. Every \
             other shared-session path clears the poison, so this refusal fires \
             or does not fire purely on which thread locked first — a guard whose \
             firing depends on scheduling is not a guard (#6654)"
        ),
    }
}

// Sweep extra, not named by #6652/#6653/#6654: the #1873 R-D remap purge bailed
// with `return 0` on a poisoned mutex. That purge is what stops a live session
// re-resolving a remapped tunnel_endpoint_id into the WRONG tunnel
// (cross-tunnel encap) or dead-ending on the R-C gate, so silently doing
// nothing is the most consequential of the six sites.
//
// RED-on-revert: restore `let Ok(sessions) = self.sessions.synced.lock() else
// { return 0; };` in purge_remapped_tunnel_sessions and this purges 0.
#[test]
fn tunnel_remap_purge_still_purges_on_poisoned_shared_mutex_6653_sweep() {
    let (mut coordinator, key) = coordinator_with_tunnel_session(7);
    let (sender, _rx) = crate::event_stream::EventStreamSender::test_sender(false, 16);
    coordinator.event_stream = Some(sender);

    poison_shared_synced(&coordinator);

    let purged = coordinator.purge_remapped_tunnel_sessions(&[7], &ForwardingState::default());
    assert_eq!(
        purged, 1,
        "the #1873 R-D remapped-tunnel purge silently did NOTHING on a poisoned \
         shared mutex, leaving the session to re-resolve its stale \
         tunnel_endpoint_id into the wrong tunnel"
    );
    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .is_none(),
        "the purged session is still in the shared map"
    );
}

// The armed tripwire, and the part of this change that survives it.
//
// Six sites drifted from the module's poison policy across five separate
// issues (#2402, #1807, #6643, and the three fixed here), which says the
// policy was carried by convention and convention lost. This asserts the
// PREDICATE directly: no production file under src/afxdp/ may take a
// shared-session surface with a bare `.lock()`.
//
// It is deliberately narrow. The needles are the exact field paths of the
// three maps and the four owner-RG indexes, so it cannot red on unrelated
// mutexes — the failure mode that got an AST-shaped guard rejected in #7294.
// It is also WRAP-INSENSITIVE: whitespace is collapsed before searching,
// because the #6652 site was spelled across four lines
// (`self\n.sessions\n.synced\n.lock()`) and a line-oriented grep would have
// walked straight past the very bug this file exists for.
#[test]
fn every_shared_session_lock_in_production_recovers_from_poison_6653() {
    use std::path::Path;

    // Exact spellings of a bare lock on a shared-session surface.
    const NEEDLES: &[&str] = &[
        "sessions.synced.lock()",
        "sessions.nat.lock()",
        "sessions.forward_wire.lock()",
        ".nat_sessions.lock()",
        ".forward_wire_sessions.lock()",
        ".reverse_prewarm_sessions.lock()",
    ];

    fn is_test_file(name: &str) -> bool {
        name.contains("test")
    }

    fn walk(dir: &Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if name != "tests" {
                    walk(&path, out);
                }
                continue;
            }
            if !name.ends_with(".rs") || is_test_file(&name) {
                continue;
            }
            // shared_ops/store.rs owns the shared-map lock policy: its
            // lock helpers are the only intended raw-lock implementation.
            if name == "store.rs"
                && path
                    .parent()
                    .and_then(Path::file_name)
                    .is_some_and(|parent| parent == "shared_ops")
            {
                continue;
            }
            let src = std::fs::read_to_string(&path).expect("read file");
            out.push((path.display().to_string(), src));
        }
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/afxdp");
    let mut files = Vec::new();
    walk(&root, &mut files);
    assert!(
        files.len() > 20,
        "scanned only {} production files under src/afxdp — the walk is \
         vacuous, so a green here proves nothing",
        files.len()
    );

    let mut offenders = Vec::new();
    for (path, src) in &files {
        // Collapse ALL whitespace so a call broken across lines by rustfmt is
        // still one contiguous string.
        let flat: String = src.split_whitespace().collect::<Vec<_>>().join("");
        for needle in NEEDLES {
            let flat_needle: String = needle.split_whitespace().collect::<Vec<_>>().join("");
            if flat.contains(&flat_needle) {
                offenders.push(format!("{path}: {needle}"));
            }
        }
    }
    offenders.sort();
    assert!(
        offenders.is_empty(),
        "non-recovering lock on a shared-session surface in production code:\n  {}\n\
         Use lock_shared_recover: every other shared-session path CLEARS the \
         poison, so a bare lock here fires or does not fire purely on which \
         thread locked first (#6652/#6653/#6654).",
        offenders.join("\n  ")
    );
}

// --- #6600: reserve-before-publish -----------------------------------------

/// A single-address pool source-NAT rule, so a synced translation names a real
/// pool port that a local flow can contend for.
fn reserve6600_forwarding() -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "pool-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "p".to_string(),
            pool_addresses: vec!["203.0.113.1/32".to_string()],
            port_low: 1024,
            port_high: 65535,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
    forwarding
}

/// A peer-synced forward entry whose NAT decision names `pool_port` on the
/// single-address pool above.
/// #7209: register one worker so `reserve_synced_translation` actually runs.
///
/// Not boilerplate. `upsert_synced_session` gates the whole coordinator-side
/// reservation on `!self.workers.records().is_empty()` — with no worker nothing
/// polls, so there is no racing local allocation to guard against and the
/// reserve is deliberately skipped. A fixture without a worker therefore never
/// reaches the code under test, and every leg below would pass by never
/// executing anything. That is how the first draft of this test failed, and it
/// failed in the right direction: leg A red because the counter stayed 0.
fn register_test_worker_7209(coordinator: &mut Coordinator) {
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands)),
        None,
    );
}

/// #7209: the degraded-import counter must move EXACTLY when an unresolved
/// zone pair actually costs something, and not otherwise.
///
/// The counter exists because the degradation is otherwise silent: the zone
/// pair fails to resolve, #6211's narrowing is skipped, the pre-#6211 fallback
/// books the reservation, and nothing anywhere says so.
///
/// Three legs, because a counter has two ways to be useless and only one of
/// them is "never fires":
///
///   A. unresolved AND source-NAT present -> counts. The empty
///      `zone_id_to_name` here is not contrived: it is exactly an HA standby's
///      first sync, before any snapshot has been applied.
///   B. resolvable -> does NOT count. Without this leg a counter bumped on
///      every import passes leg A, and the metric would climb on a healthy
///      cluster until an operator learned to ignore it.
///   C. unresolved but NO source-NAT rewrite -> does NOT count. The reservation
///      early-returns on `rewrite_src == None`, so the zone pair is never
///      consulted and nothing is lost. This is the leg that makes the metric
///      mean "something was degraded" rather than "some zone lookup missed".
///
/// Each leg asserts the zone pair's actual resolution state first, so a fixture
/// that stopped exercising the intended case fails loudly instead of passing
/// vacuously.
#[test]
fn synced_import_zone_unresolved_counts_only_real_degradation_7209() {
    // --- Leg A: unresolved, with a source-NAT rewrite to lose. -------------
    let mut unresolved = Coordinator::new();
    register_test_worker_7209(&mut unresolved);
    assert!(
        crate::afxdp::session_glue::synced_source_nat_zone_pair(
            &unresolved.forwarding,
            &test_metadata(),
        )
        .is_none(),
        "fixture no longer exercises the UNRESOLVED case — a fresh Coordinator's \
         zone_id_to_name must be empty, or leg A proves nothing"
    );
    let before = unresolved.synced_import_zone_unresolved_total();
    unresolved.upsert_synced_session(reserve6600_entry(41000, 21000));
    assert_eq!(
        unresolved.synced_import_zone_unresolved_total(),
        before + 1,
        "an import whose zone pair did not resolve, on a session that DOES carry \
         a source-NAT rewrite, must be counted — otherwise the #6211 narrowing \
         is skipped and nothing tells an operator it happened (#7209)"
    );

    // --- Leg B: resolvable -> must NOT count. ------------------------------
    let mut resolved = Coordinator::new();
    register_test_worker_7209(&mut resolved);
    let mut forwarding = ForwardingState::default();
    forwarding
        .zone_id_to_name
        .insert(TEST_LAN_ZONE_ID, "lan".to_string());
    forwarding
        .zone_id_to_name
        .insert(TEST_WAN_ZONE_ID, "wan".to_string());
    resolved.set_forwarding_for_test(forwarding);
    assert!(
        crate::afxdp::session_glue::synced_source_nat_zone_pair(
            &resolved.forwarding,
            &test_metadata(),
        )
        .is_some(),
        "fixture no longer exercises the RESOLVED case — leg B would then be a \
         second copy of leg A and could not detect an unconditional bump"
    );
    let before_b = resolved.synced_import_zone_unresolved_total();
    resolved.upsert_synced_session(reserve6600_entry(41001, 21001));
    assert_eq!(
        resolved.synced_import_zone_unresolved_total(),
        before_b,
        "an import whose zone pair RESOLVED was counted as degraded; the metric \
         then climbs on a healthy cluster and stops meaning anything (#7209)"
    );

    // --- Leg C: unresolved but nothing to lose -> must NOT count. ----------
    let mut no_nat = Coordinator::new();
    register_test_worker_7209(&mut no_nat);
    let mut entry = reserve6600_entry(41002, 0);
    entry.decision.nat = NatDecision::default(); // no rewrite_src
    assert!(
        crate::afxdp::session_glue::synced_source_nat_zone_pair(
            &no_nat.forwarding,
            &entry.metadata,
        )
        .is_none(),
        "leg C must still be an UNRESOLVED case, or it cannot distinguish the \
         source-NAT condition from the zone condition"
    );
    let before_c = no_nat.synced_import_zone_unresolved_total();
    no_nat.upsert_synced_session(entry);
    assert_eq!(
        no_nat.synced_import_zone_unresolved_total(),
        before_c,
        "an import with NO source-NAT rewrite was counted as degraded. The \
         reservation early-returns on rewrite_src == None, so the zone pair is \
         never consulted and nothing was lost — counting it makes the metric a \
         function of how much non-NAT traffic the peer syncs (#7209)"
    );
}

fn reserve6600_entry(src_port: u16, pool_port: u16) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: SessionKey {
        src_port,
        ..test_key()
    },
    decision: SessionDecision {
        resolution: test_resolution(),
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            rewrite_src_port: Some(pool_port),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    },
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    }
}

/// #6600 fail-on-revert gate: an import whose translated NAT port is already
/// owned by a LOCAL flow must be REFUSED — not published, not fanned out — and
/// counted.
///
/// Before this, `upsert_synced_session` published the shared entry (visible at
/// once on `synced`, `nat` and `forward_wire`) and only THEN enqueued the worker
/// commands. The reservation lived solely inside the worker-local upsert, and
/// `reserve_flow` refuses to steal a port a different live allocation holds —
/// with the refusal returned by nothing, counted by nothing and logged by
/// nothing. A worker that sampled an empty command queue just before the push
/// proceeds into `poll_binding` with the entry already live, and
/// the shared-hit materialize (`materialize_current_shared_under_permit`)
/// forwards on the shared row's `decision.nat` without reserving anything.
/// The session then advertised a translation this node did not own.
///
/// Reverting the pre-publish reservation in `upsert_synced_session` makes case
/// (b) go red: the entry is published and fanned out with the port unreserved.
#[test]
fn upsert_synced_session_refuses_import_whose_nat_port_is_locally_owned_6600() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );

    // (a) POSITIVE CONTROL FIRST. Without it a coordinator that refused every
    // import would satisfy (b) completely.
    let free = reserve6600_entry(40001, 50001);
    let free_key = free.key.clone();
    coordinator.upsert_synced_session(free);
    assert!(
        synced6600_contains(&coordinator, &free_key),
        "an import whose translated port is FREE must still be admitted"
    );
    assert_eq!(
        coordinator.synced_import_reserve_refused_total(),
        0,
        "an admissible import must not be counted as a reservation refusal"
    );

    // A LOCAL flow now owns pool port 50000 — the port the next import names.
    // This is the racing allocation the publish/enqueue window admits.
    let contended: u16 = 50000;
    let local_flow = SessionKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 200)),
        src_port: 44444,
        ..test_key()
    };
    // Occupied through the PUBLIC reservation entry point rather than the
    // allocator's private mint, so the test drives the same code the production
    // paths do. A different flow holding the same translated identity is
    // exactly the "different live allocation" `reserve_flow` refuses to steal
    // from.
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_untracked(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &local_flow,
            NatDecision {
                rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                rewrite_src_port: Some(contended),
                ..NatDecision::default()
            },
            false,
            None,
            1_000,
        crate::nat::SyncedSourceNatDomains::default(),
        ),
        "setup: the local flow must end up holding the exact port the import names, \
         or the case below is not exercising the collision at all"
    );

    let before = coordinator.synced_import_reserve_refused_total();

    // (b) THE CASE. An import naming the locally-owned port must be refused.
    let clashing = reserve6600_entry(40002, contended);
    let clashing_key = clashing.key.clone();
    coordinator.upsert_synced_session(clashing);

    assert!(
        !synced6600_contains(&coordinator, &clashing_key),
        "an import whose translated NAT port is owned by a LOCAL flow was PUBLISHED; \
         every packet forwarded on that shared-backed decision uses a port this node \
         does not own"
    );
    {
        let pending = commands.lock().expect("commands");
        assert!(
            !pending.iter().any(|cmd| matches!(
                cmd,
                WorkerCommand::UpsertSynced(entry) if entry.key == clashing_key
            )),
            "a refused import must not be fanned out to any worker command queue"
        );
    }
    assert_eq!(
        coordinator.synced_import_reserve_refused_total(),
        before + 1,
        "a refused import must be COUNTED — a silent drop trades one invisible \
         failure for another"
    );
}

/// #6600: with NO worker registered the pre-publish reservation is skipped.
///
/// Nothing polls, so there is no racing local allocation to guard against, and
/// an `Untracked` reservation that no worker ever adopts has no one to release
/// it. Making the coordinator reserve unconditionally would leak a pool port on
/// every early-boot / teardown import.
#[test]
fn upsert_synced_session_skips_pre_publish_reserve_with_no_workers_6600() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());

    let entry = reserve6600_entry(40003, 50002);
    let key = entry.key.clone();
    coordinator.upsert_synced_session(entry);

    assert!(
        synced6600_contains(&coordinator, &key),
        "with no workers registered the import must still be admitted"
    );
    assert_eq!(
        coordinator.synced_import_reserve_refused_total(),
        0,
        "the zero-worker path must not refuse imports"
    );
    // #18792 (P1): pre-bringup imports now reserve `NatHolder::SharedAuthority`
    // even with zero workers registered, preventing local port collisions across
    // pre-bringup/standby windows. An unrelated flow cannot steal the reserved
    // port while the synced row lives, and deleting the synced row releases
    // `SharedAuthority` cleanly so the port becomes free again.
    let unrelated = SessionKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 210)),
        src_port: 44446,
        ..test_key()
    };
    assert!(
        !crate::nat::reserve_synced_source_nat_allocation_untracked(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &unrelated,
            NatDecision {
                rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                rewrite_src_port: Some(50002),
                ..NatDecision::default()
            },
            false,
            None,
            1_000,
            crate::nat::SyncedSourceNatDomains::default(),
        ),
        "zero-worker import must hold NatHolder::SharedAuthority on the translated port (#18792)"
    );
    coordinator.delete_synced_session(key, false);
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_untracked(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &unrelated,
            NatDecision {
                rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                rewrite_src_port: Some(50002),
                ..NatDecision::default()
            },
            false,
            None,
            1_000,
            crate::nat::SyncedSourceNatDomains::default(),
        ),
        "deleting the zero-worker synced import must release SharedAuthority cleanly (#18792)"
    );
}

/// #6600: a half-taken reservation must be ROLLED BACK.
///
/// A NAT64 decision carries BOTH a v4 pool source (the source-NAT allocator)
/// and a translated `(pool v4, port)` (the per-prefix allocator), so a session
/// can be admissible to one and not the other. Without the rollback, a
/// source-NAT reservation taken moments before a NAT64 refusal is left behind
/// holding a pool port that NO worker will ever release — the import is not
/// published, so there is no session to reap.
///
/// Deleting the `release_source_nat_allocation` call in
/// `reserve_synced_translation` makes this go red.
#[test]
fn upsert_synced_session_rolls_back_source_nat_when_nat64_refuses_6600() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    coordinator.forwarding.nat64 =
        crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
            name: "nat64-wkp".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_addresses: vec!["203.0.113.1".to_string()],
            no_v6_frag_header: false,
            ..Default::default()
        }]);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );

    // A NAT64 decision naming pool port 51000 on 203.0.113.1.
    let nat64_port: u16 = 51000;
    let mk = |src_port: u16| SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: SessionKey {
        src_port,
        ..test_key()
    },
    decision: SessionDecision {
        resolution: test_resolution(),
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            rewrite_src_port: Some(nat64_port),
            nat64: true,
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    },
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };

    // Occupy the NAT64 translated identity with a DIFFERENT flow, so the
    // import's NAT64 leg refuses while its source-NAT leg succeeds.
    let squatter = mk(40010);
    assert!(
        crate::nat64::reserve_synced_nat64_allocation(
            &coordinator.forwarding.nat64,
            &squatter.key,
            squatter.decision.nat,
            false,
            1_000,
        ),
        "setup: the squatter must take the NAT64 identity"
    );

    let entry = mk(40011);
    let key = entry.key.clone();
    let before = coordinator.synced_import_reserve_refused_total();
    coordinator.upsert_synced_session(entry);

    assert!(
        !synced6600_contains(&coordinator, &key),
        "setup: the import must be refused, or the rollback is not exercised"
    );
    assert_eq!(
        coordinator.synced_import_reserve_refused_total(),
        before + 1,
        "setup: the refusal must be counted"
    );

    // THE ASSERTION: the source-NAT port the refused import briefly held must
    // be free again. An unrelated flow reserving it proves the rollback ran.
    let unrelated = SessionKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 211)),
        src_port: 44447,
        ..test_key()
    };
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_untracked(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules,
            &unrelated,
            NatDecision {
                rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                rewrite_src_port: Some(nat64_port),
                ..NatDecision::default()
            },
            false,
            None,
            1_000,
        crate::nat::SyncedSourceNatDomains::default(),
        ),
        "the source-NAT reservation taken before the NAT64 refusal was NOT rolled \
         back — it holds a pool port no worker will ever release, because no \
         session was published to reap"
    );
}

/// #6600: the coordinator's `Untracked` reservation must be ABSORBED by the
/// per-worker reservations rather than doubling them, so the last worker's
/// release still frees the port.
///
/// This is the composability claim the whole design rests on: `reserve_flow`
/// finds the identical `(flow, translated)` already live and takes its
/// idempotent early return, OR-ing the worker's bit into a mask that started
/// EMPTY (`NatHolder::Untracked` contributes no bit). If the coordinator's
/// reservation instead made the worker's reserve REFUSE, no holder bit would
/// ever be recorded and the port would leak.
#[test]
fn coordinator_pre_publish_reserve_is_absorbed_by_worker_reserve_6600() {
    let forwarding = reserve6600_forwarding();
    let entry = reserve6600_entry(40004, 50003);
    let now_ns = 1_000;

    assert!(
        crate::nat::reserve_synced_source_nat_allocation_untracked(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            &entry.key,
            entry.decision.nat,
            entry.metadata.is_reverse,
            None,
            now_ns,
        crate::nat::SyncedSourceNatDomains::default(),
        ),
        "the coordinator's reservation must succeed on a free port"
    );
    // Two workers then reserve the SAME translation, exactly as the fan-out
    // produces. Both must SUCCEED — a refusal here is the failure mode that
    // would leak the port.
    for worker_id in 0..2u32 {
        assert!(
            crate::nat::reserve_synced_source_nat_allocation_for_worker(
                &forwarding.iface_nat_allocators,
                &forwarding.source_nat_rules,
                &entry.key,
                entry.decision.nat,
                entry.metadata.is_reverse,
                None,
                now_ns,
                worker_id,
        crate::nat::SyncedSourceNatDomains::default(),
        ),
            "worker {worker_id}'s reservation must be ABSORBED by the coordinator's, \
             not refused — a refusal records no holder bit and the port leaks"
        );
    }
    // The last worker's release frees it: the port is allocatable again by an
    // unrelated flow.
    for worker_id in 0..2u32 {
        crate::nat::release_source_nat_allocation_for_worker(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            &entry.key,
            entry.decision.nat,
            entry.metadata.is_reverse,
            now_ns,
            worker_id,
        );
    }
    let other = SessionKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 201)),
        src_port: 44445,
        ..test_key()
    };
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_untracked(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            &other,
            entry.decision.nat,
            false,
            None,
            now_ns,
        crate::nat::SyncedSourceNatDomains::default(),
        ),
        "after the LAST worker released, the port must be reservable again by an \
         unrelated flow — an un-absorbed coordinator reservation would hold it forever"
    );
}

/// Read through the shared synced map's lock. `sessions.synced` is an
/// `Arc<Mutex<..>>`, so a bare `contains_key` does not compile.
fn synced6600_contains(coordinator: &Coordinator, key: &SessionKey) -> bool {
    coordinator
        .sessions
        .synced
        .lock()
        .expect("synced map")
        .contains_key(key)
}

/// #6600: the coordinator's pre-publish reservation must resolve the synced
/// zone pair through the SAME helper the worker-side upsert uses.
///
/// This matters only when two source-NAT rules share a pool address — the #6211
/// case. The zone pair narrows PASS 1 to the rule the ACTIVE node actually
/// matched; without it the reservation falls through to PASS 2, "the first rule
/// whose pool contains the address", which can be a DIFFERENT allocator. The
/// coordinator would then reserve a port in one allocator while the workers
/// reserve in another: the coordinator's check passes, the port the session
/// actually names stays unreserved, and the defect is back wearing a new shape
/// — plus a leaked port in the allocator nobody will reap from.
///
/// Replacing the shared call with a bare `None` makes this go red.
#[test]
fn coordinator_pre_publish_reserve_uses_the_workers_zone_pair_6600() {
    let mut coordinator = Coordinator::new();
    // TWO rules over the SAME pool address. Rule 0 is a decoy in a different
    // zone pair and is what PASS 2 would pick; rule 1 is the one the entry's
    // metadata names, and is what PASS 1 picks when zones resolve.
    let mut forwarding = ForwardingState::default();
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[
        crate::SourceNATRuleSnapshot {
            name: "decoy".to_string(),
            from_zone: "dmz".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "p-decoy".to_string(),
            pool_addresses: vec!["203.0.113.1/32".to_string()],
            port_low: 1024,
            port_high: 65535,
            ..crate::SourceNATRuleSnapshot::default()
        },
        crate::SourceNATRuleSnapshot {
            name: "real".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "p-real".to_string(),
            pool_addresses: vec!["203.0.113.1/32".to_string()],
            port_low: 1024,
            port_high: 65535,
            ..crate::SourceNATRuleSnapshot::default()
        },
    ]);
    forwarding
        .zone_id_to_name
        .insert(TEST_LAN_ZONE_ID, "lan".to_string());
    forwarding
        .zone_id_to_name
        .insert(TEST_WAN_ZONE_ID, "wan".to_string());
    coordinator.set_forwarding_for_test(forwarding);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );

    // Non-vacuity: the zone pair must actually RESOLVE, or both the fix and the
    // mutation see `None` and this test proves nothing.
    let meta = test_metadata();
    assert!(
        crate::afxdp::session_glue::synced_source_nat_zone_pair(&coordinator.forwarding, &meta)
            .is_some(),
        "setup: the zone pair must resolve, or the discriminator does not vary"
    );

    let port: u16 = 52000;
    let entry = reserve6600_entry(40020, port);
    let key = entry.key.clone();
    coordinator.upsert_synced_session(entry);
    assert!(
        synced6600_contains(&coordinator, &key),
        "setup: the import must be admitted"
    );

    let unrelated = SessionKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 220)),
        src_port: 44448,
        ..test_key()
    };
    let nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        rewrite_src_port: Some(port),
        ..NatDecision::default()
    };
    // The ZONE-MATCHED rule's allocator must hold the port.
    assert!(
        !crate::nat::reserve_synced_source_nat_allocation_untracked(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules[1..2],
            &unrelated,
            nat,
            false,
            None,
            1_000,
        crate::nat::SyncedSourceNatDomains::default(),
        ),
        "the coordinator did not reserve in the ZONE-MATCHED rule's allocator — it \
         resolved a different zone pair than the worker will, so the port the \
         session names stays unreserved"
    );
    // And the decoy's must NOT — otherwise the coordinator reserved in the
    // fall-through allocator, leaking a port nobody reaps from.
    assert!(
        crate::nat::reserve_synced_source_nat_allocation_untracked(
            &coordinator.forwarding.iface_nat_allocators,
            &coordinator.forwarding.source_nat_rules[0..1],
            &unrelated,
            nat,
            false,
            None,
            1_000,
        crate::nat::SyncedSourceNatDomains::default(),
        ),
        "the coordinator reserved in the DECOY rule's allocator (the PASS 2 \
         fall-through), which no worker will ever release"
    );
}

// #6785: `upsert_synced_session` used to return `()`. Its three SEMANTIC refusal
// paths each bumped a counter and returned silently, so the control handler
// answered `ok = true`, Go recorded a success, and Go's BPF mirror row stayed
// behind for a session this helper never took — the split truth #5305's
// transactional install already knows how to compensate but could not, because
// the only failure it could observe was an IPC error.
//
// These cells bind the OUTCOME, not the side effects. The existing tests already
// assert "the entry was not stored" and "the counter went up"; an implementation
// that keeps both of those and still returns `Applied` passes every one of them
// and reproduces the bug exactly. Each cell here therefore pairs a refusal with
// the SUCCESS case on the same coordinator, so "returns a refusal" cannot be
// satisfied by returning a refusal unconditionally.
#[test]
fn upsert_synced_session_reports_stale_generation_refusal_6785() {
    let coordinator = Coordinator::new();

    assert_eq!(
        coordinator.upsert_synced_session(synced_entry_with_generation(2)),
        SyncedImportOutcome::Applied,
        "a first install must report Applied"
    );
    assert_eq!(
        coordinator.upsert_synced_session(synced_entry_with_generation(1)),
        SyncedImportOutcome::RejectedStaleGeneration,
        "a strictly-older generation is refused (#2170) and the caller must be \
         told, or Go keeps a BPF row for a session this helper did not take"
    );
    // Positive control on the SAME coordinator: the refusal is selective, not a
    // blanket "reject everything after the first install".
    assert_eq!(
        coordinator.upsert_synced_session(synced_entry_with_generation(3)),
        SyncedImportOutcome::Applied,
        "a NEWER generation must still report Applied"
    );
}

#[test]
fn upsert_synced_session_reports_capacity_refusal_6785() {
    let mut coordinator = Coordinator::new();
    const LOGICAL_CEILING: u16 = 2;
    coordinator.synced_import_cap_override.store(
        LOGICAL_CEILING as usize,
        std::sync::atomic::Ordering::Relaxed,
    );
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );

    // #19130: since #18687 (5e2a5a05af) the shared-map bound is the 3N
    // aggregate (N local rows + 2N peer forward/reverse entries), so seed the N
    // local rows its sibling cells seed. A full symmetric-peer logical set then
    // fits exactly, and the next NEW forward is the first past 3N.
    seed_local_shared_rows(&coordinator, LOGICAL_CEILING);
    // A full symmetric-peer logical set fits and must all report Applied — the
    // control that stops this cell from passing on "always RejectedCapacity".
    for i in 0..LOGICAL_CEILING {
        assert_eq!(
            coordinator.upsert_synced_session(synced_entry_port(1000 + i, 0)),
            SyncedImportOutcome::Applied,
            "forward session {i} is within the ceiling and must report Applied"
        );
    }
    assert_eq!(
        coordinator.upsert_synced_session(synced_entry_port(2000, 0)),
        SyncedImportOutcome::RejectedCapacity,
        "a NEW forward past the entry ceiling is drop-newest rejected (#5674) \
         and the caller must be told — otherwise the peer's session count and \
         this node's diverge with nothing reporting it"
    );
    // A REPLACE of an already-admitted key does not grow the map and must still
    // be accepted at the ceiling, so the refusal is bounded to what it claims.
    assert_eq!(
        coordinator.upsert_synced_session(synced_entry_port(1000, 0)),
        SyncedImportOutcome::Applied,
        "a REPLACE at the ceiling must still report Applied — refusing it would \
         stop an in-flight synced session from refreshing"
    );
}
/// #11360: a queue-full import is not reported Applied; after the preceding
/// queue backlog drains, the worker re-resolves the latest shared intent.
#[test]
fn full_worker_queue_import_reports_repair_and_applies_latest_intent_11360() {
    const WORKER_ID: u32 = 120;
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        WORKER_ID,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    // #18792 (P1): non-PPTP synced imports no longer enqueue `UpsertSynced`
    // onto worker queues; PPTP-bearing imports still fan out
    // `InstallPptpAssociation` and exercise the full #11360 full-queue repair
    // obligation. Attach a valid PPTP call so this cell pins #11360's
    // repair-debt convergence path.
    let pptp_src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100));
    let pptp_dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    let pptp_call = crate::session::pptp::PptpCall::new(pptp_src, 0x1120, pptp_dst, 0x2120);
    let make_pptp_entry = |generation: u64, policy_id: u32| {
        let mut entry = synced_entry_port(52_120, 0);
        entry.key.protocol = crate::ip_proto::PROTO_GRE;
        entry.key.src_ip = pptp_src;
        entry.key.dst_ip = pptp_dst;
        entry.key.src_port = 0;
        entry.key.dst_port = 0;
        entry.key.discriminator = crate::session::TunnelDiscriminator::Pptp(pptp_call.handle());
        entry.protocol = crate::ip_proto::PROTO_GRE;
        entry.pptp_call_ids = pptp_call.to_wire_call_ids();
        entry.generation = generation;
        entry.metadata.policy_id = policy_id;
        entry
    };
    let first = make_pptp_entry(1, 41);
    let key = first.key.clone();

    {
        let mut pending = commands.lock().expect("worker commands");
        for _ in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
            pending.push_back(WorkerCommand::ForgetPptpCall(0xDEAD_BEEF));
        }
        assert_eq!(
            pending.len(),
            crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS,
            "fixture: the worker queue must be at its refusal bound"
        );
    }

    let drops_before =
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed);
    assert_eq!(
        coordinator
            .session_domain()
            .upsert_synced_session_with_pptp(first, Some(pptp_call)),
        SyncedImportOutcome::AppliedRepairPending,
        "a refused PPTP upsert must not collapse into Applied"
    );
    let latest = make_pptp_entry(2, 42);
    assert_eq!(
        coordinator
            .session_domain()
            .upsert_synced_session_with_pptp(latest, Some(pptp_call)),
        SyncedImportOutcome::AppliedRepairPending,
        "a later refused replacement must keep the repair obligation and its latest intent"
    );
    assert!(
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed)
            > drops_before,
        "push_bounded refusal must remain operator-visible in the queue-drop counter"
    );
    assert!(
        crate::afxdp::worker_queue::has_session_import_repair_debt(WORKER_ID),
        "the refused key must remain latched until worker repair completes"
    );
    assert!(
        coordinator.synced_session_contains(&key),
        "the shared authority remains committed while worker convergence is pending"
    );

    let mut worker_sessions = SessionTable::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut scratch = VecDeque::new();
    for _ in 0..64 {
        if commands.lock().expect("commands").is_empty()
            && !crate::afxdp::worker_queue::has_session_import_repair_debt(WORKER_ID)
        {
            break;
        }
        let results = apply_worker_commands(
            &commands,
            &mut worker_sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &coordinator.forwarding,
            &BTreeMap::new(),
            &dynamic_neighbors,
            WORKER_ID,
            &mut scratch,
        );
        let mut stale_replay_dropped_keys = Vec::new();
        let mut deleted_synced_keys = Vec::new();
        apply_session_import_repairs(
            &results.session_import_repairs,
            &coordinator.sessions.synced,
            &mut worker_sessions,
            SteeringMap::unshared_for_test(-1),
            &coordinator.forwarding,
            &BTreeMap::new(),
            &dynamic_neighbors,
            &mut stale_replay_dropped_keys,
            &mut deleted_synced_keys,
            WORKER_ID,
        );
        assert!(
            stale_replay_dropped_keys.is_empty(),
            "the current shared row must remain valid"
        );
        assert!(
            deleted_synced_keys.is_empty(),
            "a present shared row must not trigger the missing-authority delete path"
        );
    }
    assert!(
        commands.lock().expect("commands").is_empty(),
        "fixture: the preceding backlog must drain"
    );
    assert!(
        !crate::afxdp::worker_queue::has_session_import_repair_debt(WORKER_ID),
        "the repair latch must clear only after applying the latest shared row"
    );
    assert_eq!(
        worker_sessions
            .entry_with_origin(&key)
            .expect("worker-local row repaired")
            .1
            .policy_id,
        42,
        "repair must re-read latest shared intent rather than replay the superseded upsert"
    );
}

/// A later delete can remove shared authority while an older upsert remains
/// in the queue. The repair boundary must delete that stale worker row rather
/// than completing the debt on a shared-map miss.
#[test]
fn missing_shared_import_repair_deletes_older_queued_upsert_11360() {
    const WORKER_ID: u32 = 122;
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        WORKER_ID,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    let pptp_src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let pptp_dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 202));
    let pptp_call = crate::session::pptp::PptpCall::new(pptp_src, 0x1122, pptp_dst, 0x2122);
    let make_pptp_entry = |generation: u64| {
        let mut entry = synced_entry_port(52_122, 0);
        entry.key.protocol = crate::ip_proto::PROTO_GRE;
        entry.key.src_ip = pptp_src;
        entry.key.dst_ip = pptp_dst;
        entry.key.src_port = 0;
        entry.key.dst_port = 0;
        entry.key.discriminator = crate::session::TunnelDiscriminator::Pptp(pptp_call.handle());
        entry.protocol = crate::ip_proto::PROTO_GRE;
        entry.pptp_call_ids = pptp_call.to_wire_call_ids();
        entry.generation = generation;
        entry
    };
    let first = make_pptp_entry(1);
    let key = first.key.clone();
    assert_eq!(
        coordinator
            .session_domain()
            .upsert_synced_session_with_pptp(first.clone(), Some(pptp_call)),
        SyncedImportOutcome::Applied,
        "fixture: the older import must be accepted"
    );
    // Seed an older queued UpsertSynced ahead of the full queue prefix so the
    // repair boundary still proves it deletes an older queued upsert on miss.
    commands
        .lock()
        .expect("worker commands")
        .push_back(WorkerCommand::UpsertSynced(first));
    {
        let mut pending = commands.lock().expect("worker commands");
        while pending.len() < crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
            pending.push_back(WorkerCommand::ForgetPptpCall(0xDEAD_BEEF));
        }
    }

    let latest = make_pptp_entry(2);
    assert_eq!(
        coordinator
            .session_domain()
            .upsert_synced_session_with_pptp(latest, Some(pptp_call)),
        SyncedImportOutcome::AppliedRepairPending,
        "the full queue must latch a repair after its current FIFO prefix"
    );
    coordinator.delete_synced_session(key.clone(), false);
    assert!(
        !coordinator.synced_session_contains(&key),
        "the later delete must remove shared authority while its worker command is dropped"
    );
    assert!(
        !coordinator.synced_session_contains(&key),
        "fixture: the newest authority must be a delete"
    );

    let mut worker_sessions = SessionTable::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut scratch = VecDeque::new();
    let mut older_upsert_installed = false;
    let mut repair_delete_seen = false;
    for _ in 0..32 {
        let results = apply_worker_commands(
            &commands,
            &mut worker_sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &coordinator.forwarding,
            &BTreeMap::new(),
            &dynamic_neighbors,
            WORKER_ID,
            &mut scratch,
        );
        if worker_sessions.entry_with_origin(&key).is_some() {
            older_upsert_installed = true;
        }
        let mut stale_replay_dropped_keys = Vec::new();
        let mut deleted_synced_keys = Vec::new();
        apply_session_import_repairs(
            &results.session_import_repairs,
            &coordinator.sessions.synced,
            &mut worker_sessions,
            SteeringMap::unshared_for_test(-1),
            &coordinator.forwarding,
            &BTreeMap::new(),
            &dynamic_neighbors,
            &mut stale_replay_dropped_keys,
            &mut deleted_synced_keys,
            WORKER_ID,
        );
        repair_delete_seen |= deleted_synced_keys.contains(&key);
        if commands.lock().expect("worker commands").is_empty()
            && !crate::afxdp::worker_queue::has_session_import_repair_debt(WORKER_ID)
        {
            break;
        }
    }
    assert!(
        older_upsert_installed,
        "fixture: the old queued upsert must land before its repair boundary"
    );
    assert!(
        repair_delete_seen,
        "a shared-map miss must use DeleteSynced so flow-cache invalidation is returned"
    );
    assert!(
        worker_sessions.entry_with_origin(&key).is_none(),
        "worker-local state from the older upsert survived the latest shared delete"
    );
    assert!(
        !crate::afxdp::worker_queue::has_session_import_repair_debt(WORKER_ID),
        "the delete repair must complete the out-of-band debt"
    );
}

/// A repair boundary less than one drain budget away must stop the batch
/// before a later, conflicting upsert appended after the refusal.
#[test]
fn repair_boundary_precedes_later_upsert_within_drain_budget_11718() {
    const WORKER_ID: u32 = 126;
    crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        WORKER_ID,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    let pptp_src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 103));
    let pptp_dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 203));
    let pptp_call = crate::session::pptp::PptpCall::new(pptp_src, 0x1123, pptp_dst, 0x2123);
    let make_pptp_entry = |generation: u64, policy_id: u32| {
        let mut entry = synced_entry_port(52_123, 0);
        entry.key.protocol = crate::ip_proto::PROTO_GRE;
        entry.key.src_ip = pptp_src;
        entry.key.dst_ip = pptp_dst;
        entry.key.src_port = 0;
        entry.key.dst_port = 0;
        entry.key.discriminator = crate::session::TunnelDiscriminator::Pptp(pptp_call.handle());
        entry.protocol = crate::ip_proto::PROTO_GRE;
        entry.pptp_call_ids = pptp_call.to_wire_call_ids();
        entry.generation = generation;
        entry.metadata.policy_id = policy_id;
        entry
    };
    let refused = make_pptp_entry(1, 41);
    let key = refused.key.clone();
    {
        let mut pending = commands.lock().expect("worker commands");
        for _ in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
            pending.push_back(WorkerCommand::ForgetPptpCall(0xDEAD_BEEF));
        }
    }
    assert_eq!(
        coordinator
            .session_domain()
            .upsert_synced_session_with_pptp(refused, Some(pptp_call)),
        SyncedImportOutcome::AppliedRepairPending,
        "the full queue must record the original repair boundary"
    );

    let mut worker_sessions = SessionTable::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut scratch = VecDeque::new();
    let slices_to_leave_one_budget = crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS
        / crate::afxdp::worker_queue::WORKER_COMMAND_DRAIN_BUDGET
        - 1;
    for _ in 0..slices_to_leave_one_budget {
        let results = apply_worker_commands(
            &commands,
            &mut worker_sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &coordinator.forwarding,
            &BTreeMap::new(),
            &dynamic_neighbors,
            WORKER_ID,
            &mut scratch,
        );
        assert!(
            results.session_import_repairs.is_empty(),
            "repair became due before its recorded queue boundary"
        );
    }
    {
        let mut pending = crate::afxdp::worker_queue::lock_recover(&commands);
        for _ in 0..2 {
            assert!(
                matches!(pending.pop_front(), Some(WorkerCommand::ForgetPptpCall(_))),
                "fixture must consume two old commands before the repair boundary"
            );
        }
        crate::afxdp::worker_queue::note_worker_commands_drained(WORKER_ID, 2);
    }
    assert_eq!(
        commands.lock().expect("worker commands").len(),
        crate::afxdp::worker_queue::WORKER_COMMAND_DRAIN_BUDGET - 2,
        "the repair boundary is now 254 commands ahead"
    );

    let later = make_pptp_entry(2, 42);
    assert_eq!(
        coordinator
            .session_domain()
            .upsert_synced_session_with_pptp(later.clone(), Some(pptp_call)),
        SyncedImportOutcome::Applied,
        "the post-refusal update must enqueue after the repair boundary"
    );
    commands
        .lock()
        .expect("worker commands")
        .push_back(WorkerCommand::UpsertSynced(later));
    let results = apply_worker_commands(
        &commands,
        &mut worker_sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coordinator.forwarding,
        &BTreeMap::new(),
        &dynamic_neighbors,
        WORKER_ID,
        &mut scratch,
    );
    assert!(
        !results.session_import_repairs.is_empty(),
        "the boundary-crossing batch must make the refused repair due"
    );
    assert!(
        worker_sessions.entry_with_origin(&key).is_none(),
        "a post-refusal upsert crossed the repair boundary before the shared-authority repair"
    );

    let mut stale_replay_dropped_keys = Vec::new();
    let mut deleted_synced_keys = Vec::new();
    apply_session_import_repairs(
        &results.session_import_repairs,
        &coordinator.sessions.synced,
        &mut worker_sessions,
        SteeringMap::unshared_for_test(-1),
        &coordinator.forwarding,
        &BTreeMap::new(),
        &dynamic_neighbors,
        &mut stale_replay_dropped_keys,
        &mut deleted_synced_keys,
        WORKER_ID,
    );
    assert_eq!(
        worker_sessions
            .entry_with_origin(&key)
            .expect("repair applies latest shared row")
            .1
            .policy_id,
        42,
        "repair must re-read the latest post-refusal shared row"
    );
    let later_results = apply_worker_commands(
        &commands,
        &mut worker_sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coordinator.forwarding,
        &BTreeMap::new(),
        &dynamic_neighbors,
        WORKER_ID,
        &mut scratch,
    );
    assert!(
        later_results.session_import_repairs.is_empty(),
        "post-boundary commands must run after the repair completes"
    );
    assert!(
        commands.lock().expect("worker commands").is_empty(),
        "the post-refusal queue suffix must drain after the repair"
    );
    crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
}

/// A worker cannot unlock the refused-import prefix before its positional
/// repair is visible; otherwise repeated drains can cross the boundary while
/// the producer is descheduled between queue unlock and debt recording.
#[test]
fn refused_import_records_repair_before_queue_unlock_11718() {
    const WORKER_ID: u32 = 125;
    crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        WORKER_ID,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    {
        let mut pending = commands.lock().expect("worker commands");
        for _ in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
            pending.push_back(WorkerCommand::ForgetPptpCall(0xDEAD_BEEF));
        }
    }
    let coordinator = Arc::new(coordinator);
    let attempts_before =
        crate::afxdp::worker_queue::session_import_repair_record_attempts_for_test(WORKER_ID);
    let repair_debt_guard =
        crate::afxdp::worker_queue::lock_session_import_repair_debt_for_test(WORKER_ID);
    let pptp_src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 104));
    let pptp_dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 204));
    let pptp_call = crate::session::pptp::PptpCall::new(pptp_src, 0x1124, pptp_dst, 0x2124);
    let mut refused = synced_entry_port(52_124, 0);
    refused.key.protocol = crate::ip_proto::PROTO_GRE;
    refused.key.src_ip = pptp_src;
    refused.key.dst_ip = pptp_dst;
    refused.key.src_port = 0;
    refused.key.dst_port = 0;
    refused.key.discriminator = crate::session::TunnelDiscriminator::Pptp(pptp_call.handle());
    refused.protocol = crate::ip_proto::PROTO_GRE;
    refused.pptp_call_ids = pptp_call.to_wire_call_ids();
    refused.generation = 1;
    let import_coordinator = Arc::clone(&coordinator);
    let producer = std::thread::spawn(move || {
        import_coordinator
            .session_domain()
            .upsert_synced_session_with_pptp(refused, Some(pptp_call))
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while crate::afxdp::worker_queue::session_import_repair_record_attempts_for_test(WORKER_ID)
        == attempts_before
        && Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    let reached_record =
        crate::afxdp::worker_queue::session_import_repair_record_attempts_for_test(WORKER_ID)
            > attempts_before;
    let queue_still_locked = if reached_record {
        match commands.try_lock() {
            Err(std::sync::TryLockError::WouldBlock) => true,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                drop(poisoned.into_inner());
                false
            }
            Ok(pending) => {
                drop(pending);
                false
            }
        }
    } else {
        false
    };
    drop(repair_debt_guard);
    let outcome = producer.join().expect("import producer");
    assert!(reached_record, "producer did not reach repair recording");
    assert!(
        queue_still_locked,
        "consumer could acquire the full queue after refusal but before repair debt became visible"
    );
    assert_eq!(
        outcome,
        SyncedImportOutcome::AppliedRepairPending,
        "the refusal must leave repair debt after the producer releases its queue guard"
    );
    crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
}

/// A full per-worker repair latch escalates the shared-only import explicitly.
#[test]
fn full_worker_repair_latch_reports_overflow_instead_of_applied_11360() {
    const WORKER_ID: u32 = 121;
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        WORKER_ID,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    {
        let mut pending = commands.lock().expect("worker commands");
        for _ in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
            pending.push_back(WorkerCommand::ForgetPptpCall(0xDEAD_BEEF));
        }
    }
    let pending = crate::afxdp::worker_queue::lock_recover(&commands);
    // Fill the repair latch to ITS bound (#15105: twice the queue cap, so a
    // full queue ahead of a larger replay snapshot can obligate its whole
    // refused tail), not merely to the queue cap.
    for offset in 0..2 * crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
        let key = synced_entry_port(20_000 + offset as u16, 0).key;
        assert!(
            crate::afxdp::worker_queue::record_session_import_repair(WORKER_ID, &key, u64::MAX,),
            "fixture: repair slot {offset} must fit within the bound"
        );
    }
    drop(pending);

    let pptp_src = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 105));
    let pptp_dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 205));
    let pptp_call = crate::session::pptp::PptpCall::new(pptp_src, 0x1125, pptp_dst, 0x2125);
    let mut entry = synced_entry_port(52_121, 0);
    entry.key.protocol = crate::ip_proto::PROTO_GRE;
    entry.key.src_ip = pptp_src;
    entry.key.dst_ip = pptp_dst;
    entry.key.src_port = 0;
    entry.key.dst_port = 0;
    entry.key.discriminator = crate::session::TunnelDiscriminator::Pptp(pptp_call.handle());
    entry.protocol = crate::ip_proto::PROTO_GRE;
    entry.pptp_call_ids = pptp_call.to_wire_call_ids();
    let key = entry.key.clone();
    assert_eq!(
        coordinator
            .session_domain()
            .upsert_synced_session_with_pptp(entry, Some(pptp_call)),
        SyncedImportOutcome::AppliedRepairOverflow,
        "a full repair latch must be an explicit non-success outcome"
    );
    assert!(
        coordinator.synced_session_contains(&key),
        "overflow must not roll back the committed shared authority"
    );
    assert!(
        crate::afxdp::worker_queue::has_session_import_repair_debt(WORKER_ID),
        "the existing bounded debt must remain visible after overflow"
    );
    crate::afxdp::worker_queue::clear_session_import_repairs(WORKER_ID);
}

// The refusal reason is a wire contract: repair-pending outcomes must not
// collapse into `Applied`, and Go must distinguish pending repair/overflow
// from terminal semantic refusal and transport failure.
#[test]
fn synced_import_outcome_reason_tokens_are_distinct_6785() {
    assert_eq!(SyncedImportOutcome::Applied.refusal_reason(), None);
    assert_eq!(
        SyncedImportOutcome::AppliedRepairPending.refusal_reason(),
        None,
        "repair-pending is not a semantic refusal"
    );
    assert_eq!(
        SyncedImportOutcome::AppliedRepairOverflow.refusal_reason(),
        None,
        "repair-overflow is not a semantic refusal"
    );
    assert_ne!(
        SYNCED_IMPORT_REPAIR_PREFIX, SYNCED_IMPORT_REFUSED_PREFIX,
        "legacy Go readers map the refusal prefix to a rollback-class result"
    );
    let repair_tokens = [
        SyncedImportOutcome::AppliedRepairPending
            .repair_reason()
            .expect("pending repair must be reported"),
        SyncedImportOutcome::AppliedRepairOverflow
            .repair_reason()
            .expect("repair overflow must be reported"),
    ];
    let refusal_tokens = [
        SyncedImportOutcome::RejectedStaleGeneration
            .refusal_reason()
            .expect("stale generation is a refusal"),
        SyncedImportOutcome::RejectedCapacity
            .refusal_reason()
            .expect("capacity is a refusal"),
        SyncedImportOutcome::RejectedReserve
            .refusal_reason()
            .expect("reserve is a refusal"),
    ];
    for (i, a) in repair_tokens.iter().enumerate() {
        for (j, b) in repair_tokens.iter().enumerate() {
            if i != j {
                assert_ne!(a, b, "repair tokens {i} and {j} collide: {a}");
            }
        }
        assert!(
            refusal_tokens.iter().all(|refusal| refusal != a),
            "repair token {a} collided with a terminal refusal"
        );
    }
}

/// #6979 F1: the same two overlapping pools as `reserve6600_forwarding`, plus a
/// SECOND rule whose pool owns the identical address. Zones resolve, so PASS 1
/// actually runs — without that the reserve takes the `synced_zones == None`
/// path and never reaches the code under test.
fn f1_overlapping_forwarding() -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[
        crate::SourceNATRuleSnapshot {
            name: "snat-a".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "pool-a".to_string(),
            pool_addresses: vec!["203.0.113.1/32".to_string()],
            port_low: 1024,
            port_high: 65535,
            ..crate::SourceNATRuleSnapshot::default()
        },
        crate::SourceNATRuleSnapshot {
            name: "snat-b".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "pool-b".to_string(),
            pool_addresses: vec!["203.0.113.1/32".to_string()],
            port_low: 1024,
            port_high: 65535,
            ..crate::SourceNATRuleSnapshot::default()
        },
    ]);
    forwarding
        .zone_id_to_name
        .insert(TEST_LAN_ZONE_ID, "lan".to_string());
    forwarding
        .zone_id_to_name
        .insert(TEST_WAN_ZONE_ID, "wan".to_string());
    forwarding
}

/// #6979 F1: THE REFUSAL MUST BE VISIBLE.
///
/// The ruling trades a reservation for a refusal, and that trade is only the
/// better half because the refusal is OBSERVABLE — #8101 surfaced
/// `xpf_userspace_synced_import_reserve_refused_total` with help text saying
/// those flows will not survive a failover. If the refusal path did not reach
/// that counter, the reasoning the whole change rests on would be false while
/// every unit-level cell still passed. So it is bound here rather than assumed.
///
/// A positive control runs first: without it a coordinator that refused every
/// import would satisfy the refusal leg completely.
#[test]
fn a_pass1_refused_import_is_counted_and_not_published_6979_f1() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(f1_overlapping_forwarding());
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    assert!(
        crate::afxdp::session_glue::synced_source_nat_zone_pair(
            &coordinator.forwarding,
            &test_metadata(),
        )
        .is_some(),
        "fixture: the zone pair MUST resolve, or PASS 1 is skipped entirely and \
         this cell never reaches the code under test"
    );

    // POSITIVE CONTROL: a free identity is still admitted.
    let free = reserve6600_entry(40001, 50001);
    let free_key = free.key.clone();
    coordinator.upsert_synced_session(free);
    assert!(
        synced6600_contains(&coordinator, &free_key),
        "an import whose translated identity is FREE must still be admitted"
    );
    assert_eq!(
        coordinator.synced_import_reserve_refused_total(),
        0,
        "an admissible import must not be counted as a refusal"
    );

    // A local flow takes the identity in rule A's allocator ONLY. Rule B's pool
    // owns the same address and is still free — that is the sibling PASS 1 used
    // to fall through to.
    let contended: u16 = 50000;
    let local_flow = SessionKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 200)),
        src_port: 44444,
        ..test_key()
    };
    assert!(
        coordinator.forwarding.source_nat_rules[0]
            .pool_allocator
            .reserve_flow(
                crate::nat::SourceNatFlowKey {
                    protocol: PROTO_TCP,
                    src_ip: local_flow.src_ip,
                    dst_ip: local_flow.dst_ip,
                    src_port: local_flow.src_port,
                    dst_port: local_flow.dst_port,
                    routing_scope: 0,
                },
                crate::nat::TranslatedTuple {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                    port: contended,
                },
                0,
                false,
                1_000,
                crate::nat::NatHolder::Untracked,
            ),
        "fixture: rule A must hold the contended identity, and rule B must not"
    );
    assert!(
        !coordinator.forwarding.source_nat_rules[1]
            .pool_allocator
            .debug_is_port_occupied(0, contended),
        "fixture: rule B must be FREE, or there is no sibling to fall through to \
         and the cell cannot distinguish the fix from its absence"
    );

    let before = coordinator.synced_import_reserve_refused_total();
    let clashing = reserve6600_entry(40002, contended);
    let clashing_key = clashing.key.clone();
    coordinator.upsert_synced_session(clashing);

    assert!(
        !synced6600_contains(&coordinator, &clashing_key),
        "the import was PUBLISHED after PASS 1's rule refused. PASS 1 fell through \
         to the overlapping sibling, which accepted, so the session went live with \
         its reservation in an allocator the ACTIVE never used (#6979 F1)"
    );
    assert!(
        !coordinator.forwarding.source_nat_rules[1]
            .pool_allocator
            .debug_is_port_occupied(0, contended),
        "rule B booked the reservation for a flow the ACTIVE translated under rule \
         A — the latent half, which only detonates at failover when A re-issues \
         the identity it never learned about"
    );
    assert_eq!(
        coordinator.synced_import_reserve_refused_total(),
        before + 1,
        "the refusal was NOT counted. The whole trade — a refused import instead of \
         a wrong-allocator reservation — rests on the refusal being visible in \
         xpf_userspace_synced_import_reserve_refused_total (#8101). An increment \
         that does not happen makes the reasoning false while every unit cell \
         still passes"
    );
    {
        let pending = commands.lock().expect("commands");
        assert!(
            !pending.iter().any(|cmd| matches!(
                cmd,
                WorkerCommand::UpsertSynced(entry) if entry.key == clashing_key
            )),
            "a refused import must not be fanned out to any worker command queue"
        );
    }
}

/// #7209: `synced_import_unpublished` must count the GAP — an import the
/// local-replace guard ADMITTED but which had no kernel session map to publish
/// into — and must not count the ownership decision that used to share its
/// `if`.
///
/// The two were one conjunction:
///
/// ```ignore
/// if synced_entry_allows_local_replace(..) && let Some(fd) = ..session_map_fd
/// ```
///
/// and they mean opposite things. The FIRST operand failing is correct
/// behaviour: THIS node is forwarding-active for the owner RG (or the owner RG
/// is 0 and any RG is active here), so the
/// coordinator leaves the steering publish to the workers, which publish after
/// their own local-replace guard (#18550; this comment previously read "the
/// peer owns the redundancy group", the inverse of what the predicate tests).
/// The SECOND failing is a gap: the entry is recorded in the shared map and
/// answered to Go as installed, while no kernel row exists. A counter that
/// fired on "did not publish" would also fire on every active-owner import the
/// workers publish and report nothing, so the conjunction had to be split
/// before either could be measured.
///
/// Three legs, and B and C are the ones that earn the metric:
///
///   A. admitted, no map -> COUNTS. A fresh `Coordinator` has
///      `bpf_maps.session_map_fd == None`, which is not contrived: it is an HA
///      standby taking bulk sync before its first snapshot apply, and the
///      interval between `stop_inner` and the next `reconcile::bringup`.
///   B. this node is ACTIVE for the RG, no map -> does NOT count. Without this
///      leg the counter is a rename of "did not publish" and climbs on every
///      active-owner import (whose steering rows the workers publish).
///   C. admitted, map PRESENT -> does NOT count. `fd: -1` is a real descriptor
///      that is not a map, so the publish is attempted and fails; that failure
///      belongs to the #1789 publish-error counter, not to this one. Without
///      leg C a counter bumped on every ADMITTED import passes both A and B.
///
/// Each leg asserts the guard's actual verdict first, so a fixture that stopped
/// exercising its intended case fails loudly rather than passing vacuously.
#[test]
fn synced_import_unpublished_counts_the_absent_map_not_the_owner_decision_7209() {
    let now_secs = monotonic_nanos() / 1_000_000_000;

    // --- Leg A: admitted, and there is no map to publish into. -------------
    let mut no_map = Coordinator::new();
    register_test_worker_7209(&mut no_map);
    assert!(
        no_map.bpf_maps.load().session_map_fd.is_none(),
        "fixture no longer exercises the ABSENT-MAP case — a fresh Coordinator \
         must have no session map fd, or leg A proves nothing"
    );
    assert!(
        crate::afxdp::session_glue::synced_entry_allows_local_replace(
            &no_map.ha.rg_runtime.load(),
            test_metadata().owner_rg_id,
            now_secs,
        ),
        "fixture no longer exercises the ADMITTED case — with the local-replace \
         guard refusing, leg A would count nothing for the wrong reason"
    );
    let before_a = no_map.synced_import_unpublished_total();
    no_map.upsert_synced_session(reserve6600_entry(42000, 22000));
    assert!(
        no_map.synced_import_unpublished_total() > before_a,
        "an import the local-replace guard ADMITTED, with no kernel session map \
         to publish into, was not counted. That import is recorded in the shared \
         map and answered to Go as installed while no kernel row exists; today \
         the next reconcile's capture-and-replay covers it, but once #7209 takes \
         sync_session off the snapshot-wide mutex an import in the \
         capture-to-replay window is neither published nor replayed and there is \
         no signal at all"
    );

    // --- Leg B: THIS node is active for the RG -> workers publish. --------
    let mut owner_active = Coordinator::new();
    register_test_worker_7209(&mut owner_active);
    owner_active
        .update_ha_state(&[HAGroupStatus {
            rg_id: test_metadata().owner_rg_id,
            active: true,
            watchdog_timestamp: now_secs,
            ..HAGroupStatus::default()
        }])
        .expect("update ha state");
    assert!(
        !crate::afxdp::session_glue::synced_entry_allows_local_replace(
            &owner_active.ha.rg_runtime.load(),
            test_metadata().owner_rg_id,
            monotonic_nanos() / 1_000_000_000,
        ),
        "fixture no longer exercises the OWNER-DECLINED case — leg B would then \
         be a second copy of leg A and could not detect a counter that fires on \
         every non-publish"
    );
    assert!(
        owner_active.bpf_maps.load().session_map_fd.is_none(),
        "leg B must ALSO have no map, so the only difference from leg A is the \
         owner decision"
    );
    let before_b = owner_active.synced_import_unpublished_total();
    owner_active.upsert_synced_session(reserve6600_entry(42001, 22001));
    assert!(
        owner_active.synced_import_unpublished_total() > before_b,
        "#18550/#18792: active-RG synced imports publish BPF steering directly on \
         the coordinator without eager worker fan-out, so an absent session_map_fd \
         must be counted as an unpublished gap on active-owner imports too"
    );

    // --- Leg C: a map IS present -> the gap counter must stay still. -------
    let mut with_map = Coordinator::new();
    register_test_worker_7209(&mut with_map);
    with_map
        .bpf_maps
        .store(std::sync::Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd { fd: -1 }),
            ..Default::default()
        }));
    let before_c = with_map.synced_import_unpublished_total();
    with_map.upsert_synced_session(reserve6600_entry(42002, 22002));
    assert_eq!(
        with_map.synced_import_unpublished_total(),
        before_c,
        "an import that HAD a session map was counted as having none. fd -1 is \
         not a map, so the publish is attempted and FAILS — that failure is the \
         #1789 publish-error counter's, and folding it in here would make this \
         metric fire on every publish error too (#7209)"
    );
}

/// #7209: the worker-set gate is what keeps a peer-synced import OFF the
/// reservation path when no worker is registered, and it is load-bearing in a
/// way it did not used to be.
///
/// The gate is one operand of a short-circuiting conjunction
/// (`ha/session_import.rs`):
///
/// ```ignore
/// if entry.origin.is_peer_synced()
///     && !entry.metadata.is_reverse
///     && !self.workers.records().is_empty()          // <-- this one
///     && !self.reserve_synced_translation(&entry)
/// ```
///
/// `reserve_synced_translation` is the ONLY reader of `forwarding` on the
/// import path. `stop_inner` clears `workers.records` in the same teardown that
/// sets `self.forwarding` to `ForwardingState::default()`, so the gate is why an
/// import arriving mid-reconcile never resolves against the empty table — and
/// why the "give the import path a last-good forwarding view" design was
/// measured to be inert and dropped.
///
/// TODAY the gate reads as an optimisation, and its in-tree comment justifies it
/// as one: "nothing polls, so there is no racing local allocation to guard
/// against, and an `Untracked` reservation that no worker ever adopts has no one
/// to release it". AFTER #7209 takes `sync_session` off the snapshot-wide mutex
/// it becomes part of why a concurrent import is SAFE. A refactor that hoists
/// the reservation out of the conjunction, or reorders the operand after it,
/// would silently reintroduce a read this issue proved impossible — with every
/// other test still green, because nothing else observes it.
///
/// So: two legs whose ONLY difference is whether a worker is registered.
///
/// FAIL-ON-REVERT: delete `&& !self.workers.records().is_empty()`, or move it
/// after the `reserve_synced_translation` call, and leg A reds — the no-worker
/// import reaches the reservation, fails to resolve its zone pair against the
/// fresh Coordinator's empty forwarding, and bumps the counter.
#[test]
fn no_worker_registered_keeps_a_synced_import_off_the_reservation_path_7209() {
    // --- Leg A: NO worker -> the reservation must not run at all. ----------
    let no_worker = Coordinator::new();
    assert!(
        no_worker.workers.records().is_empty(),
        "fixture broken: a fresh Coordinator must have no worker records, or \
         leg A is not exercising the gate"
    );
    assert!(
        crate::afxdp::session_glue::synced_source_nat_zone_pair(
            &no_worker.forwarding,
            &test_metadata(),
        )
        .is_none(),
        "fixture broken: the zone pair must be UNRESOLVABLE against a fresh \
         Coordinator's empty forwarding, or reaching the reservation would bump \
         nothing and leg A could not tell the two paths apart"
    );

    // #18792 (P1): pre-bringup imports (0 workers registered) now reserve
    // `NatHolder::SharedAuthority` unconditionally (rather than skipping the
    // reservation path when no workers are registered), so both 0-worker and
    // worker-registered imports traverse the same reservation path.
    let before = no_worker.synced_import_zone_unresolved_total();
    no_worker.upsert_synced_session(reserve6600_entry(43000, 23000));
    assert!(
        no_worker.synced_import_zone_unresolved_total() > before,
        "#18792 (P1): pre-bringup synced import must reach the SharedAuthority reservation path even with 0 workers registered"
    );

    // --- Leg B: a worker IS registered -> the reservation runs. ------------
    // Without this leg, leg A passes on a build where the reservation never
    // runs for ANY import, and the gate would not be what it measures.
    let mut with_worker = Coordinator::new();
    register_test_worker_7209(&mut with_worker);
    let before_b = with_worker.synced_import_zone_unresolved_total();
    with_worker.upsert_synced_session(reserve6600_entry(43001, 23001));
    assert!(
        with_worker.synced_import_zone_unresolved_total() > before_b,
        "with a worker registered the same import must REACH the reservation \
         and count its unresolved zone pair; if it does not, leg A proves \
         nothing about the gate because the reservation is unreachable either \
         way"
    );
}

/// #7209: a reader holding the loaded descriptor set keeps those descriptors
/// OPEN across a teardown that replaces them. The refcount is the guarantee.
///
/// `BpfMaps` holds `Option<OwnedFd>`, and `OwnedFd::drop` calls `close(2)`. A
/// reader that took a raw `fd` out of a plain field could have it closed
/// underneath it by a concurrent `stop_inner` — a use-after-close, which is a
/// LIFETIME failure and not a stale read, so republishing a "current" value
/// cannot fix it. Publishing the set behind an `ArcSwap` fixes it because the
/// old set is dropped only when the last holder releases.
///
/// Safe Rust prevents the race today: every mutator takes `&mut self`, so no
/// `&self` reader can run concurrently. #7209 removes that guarantee by putting
/// the Coordinator behind an `Arc`, and this field is what replaces it. The
/// cell therefore binds the PROPERTY rather than driving the race — it holds a
/// loaded guard across the teardown and asserts the descriptor it names is
/// still open, which is exactly what a concurrent reader would depend on.
///
/// Liveness is checked with `fcntl(F_GETFD)` on the real descriptor rather than
/// by inspecting the `Option`: an assertion on the struct would pass just as
/// well if the fd had been closed, since the `Option` would still be `Some`.
/// The question is whether the KERNEL still has it.
///
/// FAIL-ON-REVERT: make `stop_inner` drop the previous set in place (or make
/// `bpf_maps` a plain field again) and the post-teardown `F_GETFD` returns
/// `EBADF`.
#[test]
fn a_held_bpf_map_set_stays_open_across_teardown_7209() {
    // A real descriptor, so `close` is observable. `dup(0)` gives one this
    // process owns without opening a file.
    let raw = unsafe { libc::dup(0) };
    assert!(raw >= 0, "fixture: dup(0) failed, errno {}", unsafe {
        *libc::__errno_location()
    });

    let mut coordinator = Coordinator::new();
    coordinator
        .bpf_maps
        .store(std::sync::Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd { fd: raw }),
            ..Default::default()
        }));

    // The reader's guard, taken BEFORE the teardown — this is the whole point.
    let held = coordinator.bpf_maps.load_full();
    assert_eq!(
        held.session_map_fd.as_ref().map(|fd| fd.fd),
        Some(raw),
        "fixture: the held set must name the descriptor under test"
    );

    // The teardown replaces the whole set. Without the refcount this is where
    // `raw` would be closed.
    coordinator.stop_inner(false);
    assert!(
        coordinator.bpf_maps.load().session_map_fd.is_none(),
        "fixture: stop_inner must have replaced the published set, or the \
         assertion below passes because no teardown happened"
    );

    // Still open, because `held` is still alive.
    let alive = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    assert!(
        alive >= 0,
        "the descriptor was CLOSED while a reader still held the set that owns \
         it — F_GETFD returned {} (errno {}). That is a use-after-close for any \
         concurrent reader, which is what #7209 makes possible by putting the \
         Coordinator behind an Arc; the refcount, not the swap, is what \
         prevents it",
        alive,
        unsafe { *libc::__errno_location() }
    );

    // Releasing the last holder closes it — the other half of the contract, and
    // what keeps this from passing on an implementation that simply leaks.
    drop(held);
    let after = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    assert!(
        after < 0,
        "the descriptor is STILL open after the last holder was dropped, so the \
         published set is leaking descriptors rather than deferring their close"
    );
}

/// #7209: a synced session's key must leave the reverse-prewarm index when the
/// session is deleted, even if the forwarding table changed while it was live.
///
/// THE HARM, not the shape. `reverse_prewarm_owner_rg_candidates` derives one
/// of an entry's two index buckets from the FIB — the RG that owns the egress
/// interface a reply to `key.src_ip` would leave by. The insert files the key
/// under the buckets computed against the forwarding live AT INSERT; the remove
/// recomputes them against the forwarding live AT REMOVE. Those are the same
/// set only while nothing moved the route, which the snapshot-wide `ServerState`
/// mutex made true incidentally for a single import — and never made true
/// across an entry's LIFETIME, because a commit that re-homes an interface sits
/// between the two.
///
/// So a route that moves between RGs strands the key in the bucket it was filed
/// under. Nothing ever removes it: the session is gone, so no later remove
/// carries it, and the bucket is only read — never rebuilt — by
/// `prewarm_reverse_synced_sessions_for_owner_rgs` on RG ACTIVATION, which is
/// the failover critical path (#4069 rewrote its key merge from O(N*M) to
/// O(N+M) precisely because its size measurably slowed a newly-primary node).
/// The leak is unbounded in the number of such sessions and permanent for the
/// life of the process.
#[test]
fn a_deleted_synced_session_leaves_no_reverse_prewarm_key_after_a_route_moves_7209() {
    let mut coordinator = Coordinator::new();
    // AT INSERT: ifindex 6 (the reply path to 10.0.61.102) belongs to RG 2,
    // while the entry's own metadata names RG 1 — two distinct buckets, which
    // is what makes the asymmetry observable at all.
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied,
        "the fixture must actually import, or nothing below is under test"
    );
    {
        let index = coordinator
            .sessions
            .owner_rg_indexes
            .reverse_prewarm_sessions
            .lock()
            .expect("prewarm index");
        assert!(
            index.get(&1).is_some_and(|keys| keys.contains(&entry.key)),
            "fixture no longer files the key under its metadata RG"
        );
        assert!(
            index.get(&2).is_some_and(|keys| keys.contains(&entry.key)),
            "fixture no longer files the key under the FIB-derived RG — without \
             that second bucket this cell cannot see the asymmetry it exists for"
        );
    }

    // A commit re-homes ifindex 6 from RG 2 to RG 1. Ordinary operator work;
    // the synced session is untouched and still live.
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());

    coordinator.delete_synced_session(entry.key.clone(), false);

    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .get(&entry.key)
            .is_none(),
        "the delete did not remove the session itself; the index assertion \
         below would then be measuring the wrong thing"
    );
    let index = coordinator
        .sessions
        .owner_rg_indexes
        .reverse_prewarm_sessions
        .lock()
        .expect("prewarm index");
    let stranded: Vec<i32> = index
        .iter()
        .filter(|(_, keys)| keys.contains(&entry.key))
        .map(|(rg, _)| *rg)
        .collect();
    assert!(
        stranded.is_empty(),
        "a DELETED synced session is still indexed for reverse prewarm under \
         RG(s) {stranded:?}. The remove recomputed the entry's buckets against \
         the CURRENT forwarding, so the bucket it was INSERTED under is never \
         cleared once a route moves between RGs. Every RG activation then walks \
         a key set that only grows, on the failover critical path (#7209)"
    );
}

/// #7209: the accept side of the cell above — clearing one key's buckets must
/// not evict anyone else's.
///
/// The removal now walks EVERY owner-RG bucket instead of a recomputed pair, so
/// the failure this guards is the mirror image of the leak: a bucket sweep that
/// takes the whole set with it. That direction is far worse than the leak it
/// replaces — a session missing from the reverse-prewarm index is a session the
/// newly-primary node does not pre-resolve at RG activation, i.e. dropped reply
/// traffic at exactly the failover the index exists to serve, whereas a
/// stranded key only costs memory and scan time.
///
/// Without this cell a mutant that empties the index on every delete passes the
/// leak cell perfectly.
#[test]
fn deleting_one_synced_session_leaves_its_neighbours_in_the_reverse_prewarm_index_7209() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());

    let doomed = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    // Same source, different port: a distinct key that lands in the SAME two
    // buckets, which is the only arrangement in which an over-broad sweep is
    // observable at all.
    let mut survivor = doomed.clone();
    survivor.key.src_port = doomed.key.src_port.wrapping_add(1);
    assert_ne!(doomed.key, survivor.key);

    assert_eq!(
        coordinator.upsert_synced_session(doomed.clone()),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coordinator.upsert_synced_session(survivor.clone()),
        SyncedImportOutcome::Applied
    );
    // BOTH keys, not just the survivor: the message below claims both are
    // filed, and a precondition that checks only one of them would let the
    // fixture drift into a shape where the two sessions do NOT share buckets —
    // in which case an over-broad sweep is invisible and this cell passes
    // without exercising anything.
    for rg in [1, 2] {
        for (name, key) in [("doomed", &doomed.key), ("survivor", &survivor.key)] {
            assert!(
                coordinator
                    .sessions
                    .owner_rg_indexes
                    .reverse_prewarm_sessions
                    .lock()
                    .expect("prewarm index")
                    .get(&rg)
                    .is_some_and(|keys| keys.contains(key)),
                "fixture no longer files the {name} session under RG {rg}; the \
                 two sessions must share BOTH buckets or an over-broad sweep is \
                 invisible here"
            );
        }
    }

    coordinator.delete_synced_session(doomed.key.clone(), false);

    let index = coordinator
        .sessions
        .owner_rg_indexes
        .reverse_prewarm_sessions
        .lock()
        .expect("prewarm index");
    for rg in [1, 2] {
        assert!(
            index
                .get(&rg)
                .is_some_and(|keys| keys.contains(&survivor.key)),
            "deleting one synced session removed a DIFFERENT live session's key \
             from RG {rg}'s reverse-prewarm bucket. That session is then not \
             pre-resolved when the RG activates, so its reply traffic drops at \
             the failover the index exists to serve (#7209)"
        );
        assert!(
            !index
                .get(&rg)
                .is_some_and(|keys| keys.contains(&doomed.key)),
            "the deleted session is still in RG {rg}'s bucket"
        );
    }
}

/// #7209: a route move ADDS the new RG's filing, and the residue it leaves is
/// bounded — the authoritative un-file at delete is what bounds it.
///
/// REPLACES a cell that asserted the opposite and was wrong. That cell required
/// a replace to NARROW the filing to `candidates(now)`, which is precisely the
/// behaviour that let a refresh taken in a blind-FIB window drop a bucket
/// nothing could restore (see
/// `a_refresh_never_drops_a_prewarm_filing_the_current_fib_cannot_rederive_7209`).
/// It is recorded rather than quietly deleted because it is the reason the
/// regression shipped: it was written to pin "no accumulation", the strongest
/// available statement, without asking what the consumer does with an extra
/// bucket versus a missing one. The consumer discards extras and never looks
/// for missing ones, so the strongest statement was the wrong one.
///
/// What is worth binding is what the old cell was reaching for: accumulation
/// must not be unbounded. It is not — a live entry accrues at most one bucket
/// per RG its reply path has ever resolved to, and the delete clears every one
/// of them.
#[test]
fn a_route_move_adds_the_new_prewarm_filing_and_delete_clears_all_of_them_7209() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert!(
        filed_under_7209(&coordinator, &entry.key).contains(&2),
        "fixture no longer files under the FIB-derived RG 2"
    );

    // ifindex 6 is genuinely RE-HOMED from RG 2 to RG 1 — the FIB can answer,
    // it just answers differently. Distinct from the blind-FIB case, and the
    // distinction is the whole reason both cells exist.
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied,
        "the replace must be ADMITTED, or the refile below never runs"
    );
    let after_move = filed_under_7209(&coordinator, &entry.key);
    assert!(
        after_move.contains(&1),
        "the replace did not file the key under the RG its reply path now \
         resolves to, so an activation of RG 1 would not pre-resolve it"
    );
    assert!(
        after_move.len() <= 8,
        "the filing set grew past any plausible RG count ({after_move:?}); \
         accumulation is supposed to be bounded by the RGs this key's reply \
         path has resolved to, not open-ended"
    );

    // The bound that makes the residue acceptable: the delete takes ALL of it,
    // whichever forwarding is live at the time.
    coordinator.delete_synced_session(entry.key.clone(), false);
    let after_delete = filed_under_7209(&coordinator, &entry.key);
    assert!(
        after_delete.is_empty(),
        "a DELETED synced session is still filed under RG(s) {after_delete:?}. \
         The residue a route move leaves is only acceptable because the delete \
         clears it; without that it is the unbounded strand again (#7209)"
    );
}

/// #7209: a session removed through a path that is NOT the coordinator's delete
/// verb must also leave the reverse-prewarm index — whatever origin the stored
/// entry carries by then.
///
/// `purge_translated_synced_hit` and the LocalDelivery replacement after
/// `take_synced_local` both drop a peer-synced forward entry via
/// `remove_shared_session` and neither calls
/// `refresh_reverse_prewarm_owner_rg_indexes`. A later coordinator delete then
/// finds no stored entry and refreshes with `(None, None)`, so nothing ever
/// names the filing again — an unbounded strand with no session behind it,
/// reached without any route move at all. This drives `remove_shared_session`
/// directly, which is the choke point all of those paths share.
///
/// TWO LEGS, and the second is the one that carries the property. The delete
/// verb ALSO un-files (`delete_synced_session_gen` refreshes with
/// `(Some(removed), None)`), so a single-leg cell using a peer-synced origin is
/// green whether or not `remove_shared_session` does anything at all — the
/// mechanism it names is masked by the other one. Leg B removes an entry whose
/// stored origin is `SharedPromote`, which is exactly what
/// `purge_translated_synced_hit` finds after `maybe_promote_synced_session`
/// republished the key, and it isolates this mechanism: an implementation that
/// gates the un-file on the stored entry being peer-synced passes leg A and
/// reds leg B. Measured — that mutant survived the whole suite before this leg
/// existed.
#[test]
fn a_removal_outside_the_delete_verb_still_unfiles_the_prewarm_key_7209() {
    for (leg, origin) in [
        ("A: still peer-synced", SessionOrigin::SyncImport),
        ("B: promoted before removal", SessionOrigin::SharedPromote),
    ] {
        let mut coordinator = Coordinator::new();
        coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
        let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key: test_key(),
        decision: test_decision(),
        metadata: test_metadata(),
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 0,
        session_id: 0,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
        persistent_lease_hold: None,
            source_nat_static: None,
        };
        assert_eq!(
            coordinator.upsert_synced_session(entry.clone()),
            SyncedImportOutcome::Applied
        );
        assert!(
            !filed_under_7209(&coordinator, &entry.key).is_empty(),
            "leg {leg}: fixture filed nothing, so the removal below would prove \
             nothing"
        );
        if origin != SessionOrigin::SyncImport {
            // What `maybe_promote_synced_session` leaves behind: the same key,
            // republished with a promoted origin, index untouched.
            let mut promoted = entry.clone();
            promoted.origin = origin;
            assert!(
                !promoted.origin.is_peer_synced(),
                "leg {leg}: fixture no longer uses a NON-peer-synced origin, so \
                 it cannot isolate the un-file from an origin gate"
            );
            publish_shared_session(
                &coordinator.sessions.synced,
                &coordinator.sessions.nat,
                &coordinator.sessions.forward_wire,
                &coordinator.sessions.owner_rg_indexes,
                &promoted,
            );
        }

        remove_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &entry.key,
        );

        let stranded = filed_under_7209(&coordinator, &entry.key);
        assert!(
            stranded.is_empty(),
            "leg {leg}: a session removed through `remove_shared_session` — the \
             path `purge_translated_synced_hit` and the LocalDelivery \
             replacement both take — is still filed for reverse prewarm under \
             RG(s) {stranded:?}, with no entry behind it. Nothing ever names \
             that filing again (#7209)"
        );
    }
}

/// #7209: a PROMOTED session's filing must survive promotion and be cleared by
/// its eventual removal.
///
/// `maybe_promote_synced_session` republishes an imported key with
/// `SessionOrigin::SharedPromote` and does NOT refresh this index, so the
/// filing made at `SyncImport` time stands — deliberately, since the activation
/// prewarm accepts `SharedPromote`. But `reverse_prewarm_owner_rg_candidates`
/// returns EMPTY for a non-peer-synced origin, so any un-file derived from the
/// stored entry computes nothing once the origin has changed. Promote, then
/// delete, and the key stranded — with no route move involved.
///
/// This is the cell that makes the un-file's unconditionality load-bearing
/// rather than incidental: an implementation that gates the sweep on
/// `previous.origin.is_peer_synced()` passes every other cell here and reds
/// this one.
#[test]
fn a_promoted_then_deleted_synced_session_leaves_no_prewarm_key_7209() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert!(
        !filed_under_7209(&coordinator, &entry.key).is_empty(),
        "fixture filed nothing before the promotion"
    );

    // What `maybe_promote_synced_session` does to the shared entry: republish
    // the same key with a promoted origin, no index refresh.
    let mut promoted = entry.clone();
    promoted.origin = SessionOrigin::SharedPromote;
    assert!(
        !promoted.origin.is_peer_synced(),
        "fixture no longer exercises a NON-peer-synced origin, which is the \
         only arrangement in which a candidates-derived un-file computes empty"
    );
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &promoted,
    );

    coordinator.delete_synced_session(entry.key.clone(), false);

    let stranded = filed_under_7209(&coordinator, &entry.key);
    assert!(
        stranded.is_empty(),
        "a PROMOTED-then-deleted synced session is still filed for reverse \
         prewarm under RG(s) {stranded:?}. The stored entry's origin is \
         SharedPromote by then, for which the candidate set is EMPTY, so any \
         un-file derived from it removes nothing — no route move required \
         (#7209)"
    );
}

/// The RGs `key` is currently filed under for reverse prewarm.
fn filed_under_7209(coordinator: &Coordinator, key: &SessionKey) -> Vec<i32> {
    let index = coordinator
        .sessions
        .owner_rg_indexes
        .reverse_prewarm_sessions
        .lock()
        .expect("prewarm index");
    let mut rgs: Vec<i32> = index
        .iter()
        .filter(|(_, keys)| keys.contains(key))
        .map(|(rg, _)| *rg)
        .collect();
    rgs.sort_unstable();
    rgs
}

/// #7209: a refresh must never DROP a reverse-prewarm filing it cannot
/// re-derive.
///
/// This is the regression PR #8479 introduced and the reason the removal is no
/// longer unconditional. That change made every refresh un-file the key from
/// EVERY bucket and then re-file only what the CURRENT forwarding could name.
/// When the FIB is momentarily blind to the reply path — a RETH member down and
/// the route not yet re-homed, or `stop_inner` having emptied `forwarding`
/// between a failed reconcile and its retry — "what the current forwarding can
/// name" is a strict SUBSET of the truth, so an ordinary peer refresh landing in
/// that window silently narrowed the filing and nothing ever restored it.
///
/// The direction matters and it is the worse one. An EXTRA bucket costs a
/// re-synthesis that `prewarm_reverse_synced_sessions_for_owner_rgs` then
/// discards, because it re-derives the reverse companion under live tables and
/// re-checks `owner_rg_set.contains(..)` before keeping anything. A MISSING
/// bucket is not checked at all — the key never enters the candidate set, so the
/// session is not pre-resolved when that RG activates. Over-filing is absorbed
/// by the consumer; under-filing is invisible to it.
///
/// So the index is add-only across a live entry's transitions, and un-filing
/// happens exactly once, when the entry is authoritatively REMOVED (which is
/// what bounds it — see the delete cell).
#[test]
fn a_refresh_never_drops_a_prewarm_filing_the_current_fib_cannot_rederive_7209() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert!(
        coordinator
            .sessions
            .owner_rg_indexes
            .reverse_prewarm_sessions
            .lock()
            .expect("prewarm index")
            .get(&2)
            .is_some_and(|keys| keys.contains(&entry.key)),
        "fixture no longer files the key under the FIB-derived RG 2, so the \
         drop this cell exists to catch could not be observed"
    );

    // The reply path goes BLIND: ifindex 6 leaves the egress table (member
    // down, or `stop_inner` emptied forwarding after a failed reconcile). The
    // route has NOT been re-homed to another RG — the FIB simply cannot answer
    // the question right now.
    coordinator.forwarding.egress.remove(&6);
    assert_eq!(
        reverse_prewarm_owner_rg_candidates_for_test(&coordinator, &entry).contains(&2),
        false,
        "fixture no longer makes the FIB BLIND to RG 2 — with RG 2 still \
         derivable this cell would pass without exercising anything"
    );

    // An ordinary peer refresh of the same live session lands in that window.
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );

    assert!(
        coordinator
            .sessions
            .owner_rg_indexes
            .reverse_prewarm_sessions
            .lock()
            .expect("prewarm index")
            .get(&2)
            .is_some_and(|keys| keys.contains(&entry.key)),
        "a peer refresh taken while the FIB could not resolve the reply path \
         DROPPED the key's RG 2 filing, and nothing restores it. If RG 2 \
         activates before this key is refreshed again the session never enters \
         the prewarm candidate set, so its reply path is not pre-resolved at \
         the failover — the failure mode the un-filing sweep was supposed to \
         avoid, inverted (#7209)"
    );
}

#[cfg(test)]
fn reverse_prewarm_owner_rg_candidates_for_test(
    coordinator: &Coordinator,
    entry: &SyncedSessionEntry,
) -> FastSet<i32> {
    super::shared_ops::reverse_prewarm_owner_rg_candidates_for_test(
        &coordinator.forwarding,
        coordinator.dynamic_neighbors_ref(),
        entry,
    )
}

// ---------------------------------------------------------------------------
// #7209 scope item 2 — the four blocking calls off the `ServerState` lock.
//
// PREMISE RESULT, and it is a NEGATIVE one worth having in executable form:
// scope item 2 is NOT independent of the derived-state work item 1 needs. It
// was scoped as the route that needs no `forwarding` sharing, which is true —
// and it still cannot be taken naively, for a different reason.
//
// Every one of the four blocking calls (the 10 s worker-readiness barrier, the
// 500 ms mlx5 teardown quiesce, the unbounded worker `join()`, the map-pin
// opens) runs INSIDE `Coordinator::reconcile`. Taking any of them off the lock
// means dropping the `ServerState` guard partway through that transaction, and
// the quiesce — a pure `thread::sleep` touching no coordinator state, so the
// most obviously safe of the four — sits immediately AFTER `stop_inner(false)`,
// which sets `self.forwarding = ForwardingState::default()`.
//
// So the window a released lock opens is precisely a window in which
// `Coordinator.forwarding` is EMPTY, and `sync_session` dispatches through
// that same mutex. An import landing there synthesizes its reverse companion
// against the empty table.
//
// The cells below establish the two halves of why that matters, both green
// today, both derived from running code rather than from the lock graph:
//
//   1. the companion IS built and published from an empty forwarding table
//      (`synthesized_synced_reverse_entry` has exactly one early return, on
//      `is_reverse`, so there is no forwarding-dependent `None` arm), and
//   2. the reconcile's own replay does NOT repair it — `replay_synced_sessions`
//      publishes `entry.decision` verbatim and re-queues the entry; it never
//      re-synthesizes.
//
// Today that pair is LATENT rather than live: the only path that reaches this
// state without a lock move is a standby taking bulk sync before its first
// apply, and RG activation re-derives the companion through
// `prewarm_reverse_synced_sessions_for_owner_rgs` before it can matter
// (measured: NoRoute/ifindex 0/owner 0 before, ForwardCandidate/ifindex 6/
// owner 2 after). A mid-life `apply_snapshot` on an already-ACTIVE node
// reaches no activation, so once a lock release puts an import in this window
// there is nothing left to repair it.
//
// These are characterization cells: they pin what the code does now, so
// whoever changes it gets a red rather than a paragraph. When item 1 lands —
// either refusing the companion when its inputs are absent, or deferring the
// synthesis to the replay — cell 2 is the one that must flip, and flipping it
// is the signal that item 2 became safe.

/// #7209 item 2: a synced import taken while `forwarding` is empty publishes a
/// reverse companion whose reply path resolves to NOTHING.
///
/// The control leg is what makes this a statement about the empty table rather
/// than about the fixture: the same entry, imported against a populated table,
/// resolves to a real egress.
#[test]
fn an_import_under_an_emptied_forwarding_table_publishes_a_dead_reverse_companion_7209() {
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    let reverse_key = reverse_session_key(&entry.key, entry.decision.nat);

    // CONTROL: a populated table resolves the companion's reply path.
    let mut healthy = Coordinator::new();
    healthy.set_forwarding_for_test(test_forwarding_state_split_rgs());
    // HA state BEFORE the import, and it is load-bearing rather than setup:
    // `owner_rg_for_resolution` only names an RG for a resolution the node can
    // actually forward. With no RG locally active the reply path resolves to
    // `FabricRedirect` and the companion's owner RG is 0 — the same value the
    // empty-table leg produces, for a completely different reason. Without
    // this the control could not distinguish "resolved to a real owner" from
    // "resolved to nothing", which is the whole contrast.
    let _ = healthy.update_ha_state(&[
        HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        },
        HAGroupStatus {
            rg_id: 2,
            active: true,
            ..HAGroupStatus::default()
        },
    ]);
    assert_eq!(
        healthy.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );
    let resolved = healthy
        .sessions
        .synced
        .lock()
        .expect("synced")
        .get(&reverse_key)
        .cloned()
        .expect("CONTROL: the companion must exist at all");
    // NOT pinned to a specific disposition: with this fixture's split RGs and
    // `fabric_ingress` metadata the reply path resolves to `FabricRedirect`
    // rather than `ForwardCandidate`, and either is a REAL resolution. What
    // the control has to establish is that a populated table produces one at
    // all — pinning the variant would be pinning the fixture's topology.
    assert_ne!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::NoRoute,
        "CONTROL: with a populated forwarding table the companion must resolve \
         to SOMETHING. If it does not, the fixture — not the empty table — is \
         what the main leg below is measuring"
    );
    assert!(
        resolved.metadata.owner_rg_id > 0,
        "CONTROL: the companion must take a real owner RG from the populated \
         table, or the owner-RG assertion in the main leg proves nothing"
    );

    // THE WINDOW: exactly what `stop_inner(false)` leaves behind, which is the
    // state a released lock would expose during the 500 ms mlx5 quiesce.
    let mut torn_down = Coordinator::new();
    torn_down.set_forwarding_for_test(ForwardingState::default());
    assert_eq!(
        torn_down.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied,
        "the import must be ADMITTED in this window — a refusal here would be a \
         different (and better) outcome than the one this cell describes"
    );
    let dead = torn_down
        .sessions
        .synced
        .lock()
        .expect("synced")
        .get(&reverse_key)
        .cloned()
        .expect(
            "the companion was NOT published from an empty forwarding table. \
             That would mean `synthesized_synced_reverse_entry` grew a \
             forwarding-dependent None arm — the #7209 item-1 fix — and this \
             cell has become the wrong description",
        );
    assert_eq!(
        dead.decision.resolution.disposition,
        ForwardingDisposition::NoRoute,
        "the companion's reply path resolved to something other than NoRoute \
         from an EMPTY forwarding table. Either the fixture is not exercising \
         the window, or the synthesis grew an input this cell does not model"
    );
    assert_eq!(
        dead.metadata.owner_rg_id, 0,
        "the companion carries a real owner RG despite no forwarding state to \
         derive one from"
    );
    assert_eq!(
        dead.decision.resolution.egress_ifindex, 0,
        "the companion carries a real egress ifindex despite an empty table"
    );
}

/// #7209 item 1 (shape ii): the reconcile's replay RE-DERIVES a reverse
/// companion under the live tables, repairing one that was synthesized from a
/// forwarding table which could not resolve the reply path.
///
/// REPLACES a characterization cell that asserted the opposite. That one pinned
/// the pre-fix behaviour — the replay republished `entry.decision` verbatim —
/// so that the blocker on scope item 2 was a red rather than a paragraph. It
/// did its job: it went red the moment the repair landed, and its failure
/// message carried the instruction for this rewrite.
///
/// Three assertions, and the third is the one that keeps the metric honest:
///
///   1. the replayed companion resolves under the LIVE table;
///   2. the SHARED MAP is repaired too, not just the replayed copy — that map
///      is the authority a later prewarm, export or replay reads, so fixing
///      only one of the two would leave the stale value to be re-adopted;
///   3. a steady-state replay, where the stored companion already agrees with
///      what the table resolves, does NOT bump the counter. Without that leg a
///      counter bumped on every replayed companion passes the first two and
///      becomes a function of how often the box reconciles rather than of how
///      often a companion was built from a table that could not answer.
#[test]
fn the_reconcile_replay_rederives_a_dead_reverse_companion_7209() {
    let mut coordinator = Coordinator::new();
    // The window: torn-down forwarding, exactly as `stop_inner(false)` leaves.
    coordinator.set_forwarding_for_test(ForwardingState::default());
    // HA state goes in FIRST, and the ordering is load-bearing rather than
    // setup. `update_ha_state` runs `prewarm_reverse_synced_sessions_for_owner_
    // rgs` on an RG ACTIVATION, which re-synthesizes every companion — so
    // calling it after the import would repair the companion before the replay
    // ever ran, and this cell would pass its disposition assertions for the
    // prewarm's reason rather than the replay's. Measured: it did, and only the
    // counter assertion caught it. Activating here, with no sessions yet, makes
    // the prewarm a no-op and leaves the replay as the only repair path.
    let _ = coordinator.update_ha_state(&[
        HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        },
        HAGroupStatus {
            rg_id: 2,
            active: true,
            ..HAGroupStatus::default()
        },
    ]);
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    let reverse_key = reverse_session_key(&entry.key, entry.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .get(&reverse_key)
            .expect("companion")
            .decision
            .resolution
            .disposition,
        ForwardingDisposition::NoRoute,
        "the fixture must start from a DEAD companion, or the repair below has \
         nothing to repair and this cell passes vacuously"
    );

    // The reconcile now completes: `apply_snapshot` installs the new table
    // BEFORE `bring_up_workers` reaches the replay, which is what makes the
    // replay a repair point at all.
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    let replay_entries = coordinator.snapshot_shared_session_entries();
    assert!(
        replay_entries.iter().any(|e| e.key == reverse_key),
        "the companion must be IN the replay set, or this cell asserts a repair \
         of something the replay never saw"
    );
    let queues = WorkerCommandQueues::new(BTreeMap::from([(
        0u32,
        Arc::new(crate::afxdp::WorkerCommandQueue::new()),
    )]));
    let before = coordinator.synced_reverse_rederived_total();
    let replayed = coordinator.replay_synced_sessions(
        &replay_entries,
        &queues,
        SteeringMap::unshared_for_test(-1),
    );
    assert!(replayed > 0, "the replay processed nothing");

    // (2) the SHARED MAP — the authority — is what must be repaired.
    let after = coordinator
        .sessions
        .synced
        .lock()
        .expect("synced")
        .get(&reverse_key)
        .cloned()
        .expect("companion after replay");
    assert_ne!(
        after.decision.resolution.disposition,
        ForwardingDisposition::NoRoute,
        "the replay left the companion resolving to NOTHING. It was synthesized \
         from an empty forwarding table and the reconcile that reinstalled the \
         table is the only thing that ever re-derives it on a node that does \
         not subsequently fail over (#7209)"
    );
    assert!(
        after.metadata.owner_rg_id > 0,
        "the repaired companion still carries owner RG 0, so it was not \
         re-derived under the live table"
    );
    // #18792 (P4): worker respawn replay repairs `shared_sessions` and BPF
    // steering without eagerly fanning out `UpsertSynced` to worker queues —
    // workers materialize the repaired companion lazily on first packet hit.
    assert!(
        queues
            .get(&0)
            .expect("worker 0 queue")
            .lock()
            .expect("queue")
            .iter()
            .all(|cmd| cmd.synced_upsert().is_none()),
        "P4 lazy replay must not eagerly fan out UpsertSynced to worker queues (#18792)"
    );

    assert_eq!(
        coordinator.synced_reverse_rederived_total(),
        before + 1,
        "the repair must be COUNTED — it is the instrument that makes the \
         import-under-an-unanswerable-table window measurable rather than \
         argued from the lock graph (#7209)"
    );

    // (3) CONTROL: replaying again, with nothing changed, must be inert.
    let steady_entries = coordinator.snapshot_shared_session_entries();
    let steady_before = coordinator.synced_reverse_rederived_total();
    coordinator.replay_synced_sessions(
        &steady_entries,
        &queues,
        SteeringMap::unshared_for_test(-1),
    );
    assert_eq!(
        coordinator.synced_reverse_rederived_total(),
        steady_before,
        "a steady-state replay, whose stored companion already agrees with the \
         live table, was counted as a repair. The metric then climbs with \
         reconcile frequency and stops meaning 'a companion was built from a \
         table that could not answer' (#7209)"
    );
}

/// #7209 item 2: `stop_inner(false)` leaves `forwarding` EMPTY — which is what
/// makes the two cells above a statement about a real window rather than a
/// contrived one.
///
/// The three cells together are the whole argument for why two of the four
/// blocking calls cannot be taken off the lock until item 1 lands:
///
///   1. `stop_inner(false)` empties `forwarding`            (this cell)
///   2. an import in that state builds a dead companion     (the cell above)
///   3. the reconcile's replay does not repair it           (the cell above)
///
/// and the quiesce + the worker `join()` both run INSIDE that window
/// (`teardown::tear_down` calls `stop_inner(false)` and only then sleeps; the
/// joins happen within `stop_inner` itself), so a lock released around either
/// exposes exactly the state leg 2 measures.
///
/// The other two do NOT. `preflight_map_fds` runs BEFORE `tear_down`, with the
/// previous table still installed; and the 10 s readiness barrier runs inside
/// `bring_up_workers`, which `reconcile` calls AFTER `snapshot::apply_snapshot`
/// has assigned `coord.forwarding = new_forwarding`. Both of those windows have
/// a populated table, so neither is blocked by item 1 — which matters because
/// the barrier is the one that blows the Go side's 3 s round-trip budget.
///
/// `clear_synced_state = false` is the reconcile's argument, and it is the
/// interesting one: the shared synced map SURVIVES, which is why an import
/// landing in the window is still there for the replay to find (#8171) — and
/// therefore why the dead companion it built survives too.
#[test]
fn stop_inner_empties_the_forwarding_table_that_a_released_lock_would_expose_7209() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    assert!(
        !coordinator.forwarding.egress.is_empty(),
        "fixture starts with an EMPTY table, so it cannot show that stop_inner \
         is what empties it"
    );
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );

    coordinator.stop_inner(false);

    assert!(
        coordinator.forwarding.egress.is_empty() && coordinator.forwarding.connected_v4.is_empty(),
        "stop_inner(false) no longer empties the forwarding table. If that is \
         now true the window this issue's item 2 is blocked on has closed, and \
         the two cells above describe a state that can no longer be reached — \
         re-derive the sequencing before trusting either (#7209)"
    );
    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .contains_key(&entry.key),
        "stop_inner(false) must NOT clear the shared synced map — the replay \
         reads it live (#8171), and an import that landed in the window is only \
         reachable afterwards because this map survives"
    );
}

// ===== #8138: the tunnel-remap purge must release the import-time reservation

/// A snapshot carrying the pool-SNAT rule, optionally owning tunnel id 7.
///
/// Both states are built by the PRODUCTION builder from these snapshots, so the
/// allocator carryover (`Arc::clone` in `forwarding_build`) is the real one —
/// which is the whole reason a release against the NEW state reaches the
/// reservation the OLD state minted.
fn purge8138_snapshot(with_tunnel: bool) -> ConfigSnapshot {
    use crate::ConfigSnapshot;
    use crate::protocol::snapshot::TunnelEndpointSnapshot;
    let mut snap = ConfigSnapshot::default();
    snap.source_nat_rules = vec![crate::SourceNATRuleSnapshot {
        name: "pool-snat".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "p".to_string(),
        pool_addresses: vec!["203.0.113.1/32".to_string()],
        port_low: 1024,
        port_high: 65535,
        ..crate::SourceNATRuleSnapshot::default()
    }];
    if with_tunnel {
        snap.tunnel_endpoints = vec![TunnelEndpointSnapshot {
            id: 7,
            interface: "gr-0/0/0.0".to_string(),
            ifindex: 77,
            mode: "gre".to_string(),
            outer_family: "inet".to_string(),
            source: "10.1.1.1".to_string(),
            destination: "10.1.1.2".to_string(),
            ..Default::default()
        }];
    }
    snap
}

fn purge8138_entry(src_port: u16, pool_port: u16, tunnel_id: u16) -> SyncedSessionEntry {
    let mut e = reserve6600_entry(src_port, pool_port);
    e.decision.resolution.tunnel_endpoint_id = tunnel_id;
    e
}

/// True when `pool_port` is still held: a DIFFERENT flow naming the same
/// translated tuple cannot reserve it.
fn purge8138_port_held(
    allocs: &std::sync::Arc<crate::nat::InterfaceNatAllocators>,
    rules: &[crate::nat::SourceNatRule],
    src_port: u16,
    pool_port: u16,
    now_ns: u64,
) -> bool {
    let probe = purge8138_entry(src_port, pool_port, 7);
    !crate::nat::reserve_synced_source_nat_allocation_untracked(
        allocs,
        rules,
        &probe.key,
        probe.decision.nat,
        probe.metadata.is_reverse,
        None,
        now_ns,
        crate::nat::SyncedSourceNatDomains::default(),
    )
}

/// #8138 on the REAL refresh path: a tunnel-remap purge must free the pool port
/// the coordinator reserved when it imported the session.
///
/// This drives `refresh_runtime_snapshot` — a production entry point — rather
/// than calling the purge with a hand-picked forwarding. That distinction is the
/// point of the test: #8124's removed repair worked in a fixture and freed
/// nothing in production, because the state its caller actually held was never
/// checked. Here the argument the purge receives is chosen by the production
/// code, so a call site that reverts to a state holding no allocators reds this.
#[test]
fn tunnel_remap_purge_releases_untracked_reservation_on_refresh_8138() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(crate::afxdp::forwarding_build::build_forwarding_state(
        &purge8138_snapshot(true),
    ));
    coordinator.validation.snapshot_installed = true;
    assert!(
        coordinator.forwarding.tunnel_endpoints.contains_key(&7),
        "precondition: the prior forwarding must OWN tunnel id 7, or the refresh \
         has no remap to purge and every assertion below passes vacuously. This \
         fired on the first draft: the snapshot row was dropped by the builder \
         for want of a parseable source/destination."
    );
    register_test_worker_7209(&mut coordinator);

    let allocs = std::sync::Arc::clone(&coordinator.forwarding.iface_nat_allocators);
    let rules = coordinator.forwarding.source_nat_rules.clone();

    let entry = purge8138_entry(41000, 50100, 7);
    let key = entry.key.clone();
    coordinator.upsert_synced_session(entry);

    assert!(
        purge8138_port_held(&allocs, &rules, 41001, 50100, 1_000),
        "precondition: the import must have taken the reservation — without it \
         every assertion below passes by never exercising anything"
    );
    assert_eq!(
        coordinator.tunnel_purge_reservations_released_total(),
        0,
        "nothing has been purged yet"
    );

    // The remap: the same config, tunnel id 7 gone. The pool rule SURVIVES, as
    // it does in the field — a tunnel remap does not delete the NAT pool.
    coordinator
        .refresh_runtime_snapshot(&purge8138_snapshot(false))
        .expect("refresh must succeed");

    assert!(
        !synced6600_contains(&coordinator, &key),
        "the remapped session must be purged"
    );
    assert!(
        !purge8138_port_held(&allocs, &rules, 41002, 50100, 2_000),
        "#8138: the purge must RELEASE the import-time reservation. It is taken \
         as NatHolder::Untracked, which contributes no holder bit, so the \
         teardown sweeps -- which clear BITS -- free nothing against it and the \
         (pool_addr, port) is held for the life of the allocator."
    );
    assert_eq!(
        coordinator.tunnel_purge_reservations_released_total(),
        1,
        "exactly one reservation was stranded and exactly one was released"
    );
}

/// The #8124 trap, made executable: releasing against the forwarding the
/// RECONCILE caller holds frees nothing, and must therefore count nothing.
///
/// `coordinator/reconcile/snapshot.rs` runs the purge after `stop_inner(false)`
/// has DEFAULTED `coord.forwarding` — no rules, no allocators. #8124 originally
/// drove the release there; it freed nothing AND incremented the repair counter,
/// reporting a repair that did not happen. It was removed before merge rather
/// than shipped.
///
/// This cell is the negative control for that counter. It pins BOTH halves: the
/// port stays held (so the caller cannot claim the leak is closed) and the
/// counter stays 0 (so it cannot claim a repair). A counter incremented on
/// attempt rather than on outcome passes the first half and fails here.
#[test]
fn purge_release_against_defaulted_forwarding_frees_nothing_and_counts_nothing_8138() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(crate::afxdp::forwarding_build::build_forwarding_state(
        &purge8138_snapshot(true),
    ));
    register_test_worker_7209(&mut coordinator);

    let allocs = std::sync::Arc::clone(&coordinator.forwarding.iface_nat_allocators);
    let rules = coordinator.forwarding.source_nat_rules.clone();

    coordinator.upsert_synced_session(purge8138_entry(41010, 50110, 7));
    assert!(
        purge8138_port_held(&allocs, &rules, 41011, 50110, 1_000),
        "precondition: the reservation must be held"
    );

    // #18802: the reconcile site's state, in full. `stop_inner(false)` both
    // defaults `coord.forwarding` and PUBLISHES that default view before the
    // purge runs. Since #16575 (8bb8d11e56) the synced delete the purge
    // drives releases the holder-less reservation itself, against the
    // published view; with only the argument defaulted, that release found
    // the live allocators and freed and counted the port, so this cell no
    // longer modelled the reconcile site.
    coordinator.set_forwarding_for_test(ForwardingState::default());

    // Exactly what the reconcile caller would pass if it read `self.forwarding`.
    let purged = coordinator.purge_remapped_tunnel_sessions(&[7], &ForwardingState::default());

    assert_eq!(
        purged, 1,
        "the session is still purged — this is about the port"
    );
    assert!(
        purge8138_port_held(&allocs, &rules, 41012, 50110, 2_000),
        "a release against a DEFAULTED forwarding has no allocators to free from"
    );
    assert_eq!(
        coordinator.tunnel_purge_reservations_released_total(),
        0,
        "#8138/#8124: a repair that freed nothing must not be COUNTED. An \
         operator reading a non-zero repair count here would conclude the leak \
         is being handled while every port stayed held."
    );
}

/// Negative control: a purged session that never took a reservation must not
/// move the counter. Without this, a counter incremented once per purged
/// session — rather than once per actual free — passes every cell above.
#[test]
fn purge_of_a_session_without_snat_counts_no_release_8138() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(crate::afxdp::forwarding_build::build_forwarding_state(
        &purge8138_snapshot(true),
    ));
    register_test_worker_7209(&mut coordinator);

    // Same session shape, but no source-NAT rewrite: nothing was ever reserved.
    let mut entry = purge8138_entry(41020, 50120, 7);
    entry.decision.nat.rewrite_src = None;
    entry.decision.nat.rewrite_src_port = None;
    coordinator.upsert_synced_session(entry);

    let purged = coordinator.purge_remapped_tunnel_sessions(&[7], &coordinator.forwarding.clone());

    assert_eq!(purged, 1, "the session is purged");
    assert_eq!(
        coordinator.tunnel_purge_reservations_released_total(),
        0,
        "a session with no NAT rewrite reserved nothing, so there is nothing to \
         release and nothing to count"
    );
}

/// Bind the ARGUMENT both production call sites pass.
///
/// The cells above drive `refresh_runtime_snapshot`, which is one of the two
/// call sites. The other — `coordinator/reconcile/snapshot.rs` — runs after
/// worker teardown and cannot be stood up in a unit test, so nothing executable
/// covers it. That is exactly the site where the argument matters most:
/// `stop_inner(false)` has defaulted `coord.forwarding`, so reverting this
/// argument to `&coord.forwarding` restores the #8124 behaviour (frees nothing)
/// while every executable cell stays green.
///
/// A source assertion is the honest instrument available. It is keyed on the
/// ARGUMENT, not on the call being present, and it carries a positive control:
/// if the function name itself stops appearing, the pattern is wrong rather than
/// the argument missing.
#[test]
fn both_purge_call_sites_release_against_new_forwarding_8138() {
    for (path, src) in [
        (
            "coordinator/reconcile/snapshot.rs",
            include_str!("coordinator/reconcile/snapshot.rs"),
        ),
        (
            "coordinator/snapshot_refresh.rs",
            include_str!("coordinator/snapshot_refresh.rs"),
        ),
    ] {
        // POSITIVE CONTROL first: a file that no longer calls the purge at all
        // would satisfy the argument assertion vacuously.
        assert!(
            src.contains("purge_remapped_tunnel_sessions("),
            "positive control failed: {path} no longer calls \
             purge_remapped_tunnel_sessions at all, so this cell is checking \
             nothing. The call moved or was renamed — fix the pattern, do not \
             delete the assertion."
        );
        assert!(
            src.contains("purge_remapped_tunnel_sessions(&tunnel_purge_ids, &new_forwarding)"),
            "#8138: {path} must release against `new_forwarding`. Releasing \
             against `coord.forwarding`/`self.forwarding` is the #8124 defect: \
             at the reconcile call site `stop_inner(false)` has already \
             DEFAULTED it, so the release frees nothing while looking like a \
             repair. `new_forwarding` carries the same allocators by Arc::clone, \
             which is why it reaches the reservation."
        );
    }
}

// ---------------------------------------------------------------------------
// #14961 (D26-05): the tunnel-remap purge must release BOTH allocator
// families. Before this fix `purge_remapped_tunnel_sessions` released only
// the source-NAT leg, so a purged NAT64 session stranded its translated
// `(pool v4, port)` for the life of the NAT64 allocator. The adopted-worker
// control pins the untracked-release direction: a reservation a worker HAS
// adopted must survive the purge (its own teardown frees it), and must not
// be counted as freed.
// ---------------------------------------------------------------------------

fn purge14961_nat64_entry(src_port: u16, pool_port: u16, tunnel_id: u16) -> SyncedSessionEntry {
    let mut e = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6("2001:db8::1".parse().unwrap()),
        dst_ip: IpAddr::V6("64:ff9b::0808:0808".parse().unwrap()),
        src_port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    },
    decision: SessionDecision {
        resolution: {
            let mut r = test_resolution();
            r.tunnel_endpoint_id = tunnel_id;
            r
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            rewrite_src_port: Some(pool_port),
            nat64: true,
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    },
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    e.metadata.is_reverse = false;
    e
}

fn purge14961_forwarding() -> ForwardingState {
    let mut forwarding = reserve6600_forwarding();
    forwarding.nat64 = crate::nat64::Nat64State::from_snapshots(&[crate::NAT64RuleSnapshot {
        name: "nat64-wkp".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.1".to_string()],
        ..Default::default()
    }]);
    forwarding
}

fn purge14961_flow(key: &SessionKey) -> crate::nat::SourceNatFlowKey {
    crate::nat::SourceNatFlowKey {
        protocol: key.protocol,
        src_ip: key.src_ip,
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: key.src_port,
        dst_port: key.dst_port,
        routing_scope: 0,
    }
}

/// THE BINDING (#14961): a tunnel-purged NAT64 session's import-time
/// (Untracked) reservation must be released by the purge.
///
/// RED pre-fix: the purge released only SNAT, so the NAT64 BIB active
/// reference stays at 1. (Occupancy alone cannot show this — a NAT64
/// release retains the idle BIB lease — so the active-flow count is the
/// observable.)
#[test]
fn tunnel_remap_purge_releases_nat64_reservation_14961() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(purge14961_forwarding());
    register_test_worker_7209(&mut coordinator);

    let entry = purge14961_nat64_entry(42000, 51100, 7);
    let key = entry.key.clone();
    coordinator.upsert_synced_session(entry);

    let alloc = &coordinator.forwarding.nat64.prefixes[0].port_allocator;
    let flow = purge14961_flow(&key);
    let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;
    assert_eq!(
        alloc
            .debug_persistent_lease_for_flow(&flow, permit)
            .map(|l| l.active_flows),
        Some(1),
        "precondition: the import must have taken the NAT64 reservation — \
         without it every assertion below passes by never exercising anything"
    );
    assert_eq!(coordinator.tunnel_purge_reservations_released_total(), 0);

    let purged = coordinator.purge_remapped_tunnel_sessions(&[7], &coordinator.forwarding.clone());
    assert_eq!(purged, 1, "the remapped session must be purged");
    assert_eq!(
        alloc
            .debug_persistent_lease_for_flow(&flow, permit)
            .map(|l| l.active_flows),
        Some(0),
        "#14961: the purge stranded the NAT64 reservation — it released only \
         the source-NAT leg, so the imported NAT64 (pool v4, port) stays held \
         for the life of the allocator"
    );
    assert_eq!(
        coordinator.tunnel_purge_reservations_released_total(),
        1,
        "exactly one reservation (the NAT64 one) was freed and must be counted once"
    );
}

/// ADOPTED-WORKER CONTROL (#14961): if a worker HAS adopted the reservation
/// (holds a bit), the purge's untracked release must NOT free it and must
/// NOT count it — the worker's own teardown is the only safe releaser.
#[test]
fn tunnel_remap_purge_preserves_adopted_nat64_reservation_14961() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(purge14961_forwarding());
    register_test_worker_7209(&mut coordinator);

    let entry = purge14961_nat64_entry(42010, 51110, 7);
    let key = entry.key.clone();
    let nat = entry.decision.nat;
    coordinator.upsert_synced_session(entry);
    // Worker 0 adopts the reservation, as its UpsertSynced would.
    assert!(crate::nat64::reserve_synced_nat64_allocation_for_worker(
        &coordinator.forwarding.nat64,
        &key,
        nat,
        false,
        1_500,
        0,
    ));

    let purged = coordinator.purge_remapped_tunnel_sessions(&[7], &coordinator.forwarding.clone());
    assert_eq!(
        purged, 1,
        "the session is still purged — this is about the port"
    );
    let alloc = &coordinator.forwarding.nat64.prefixes[0].port_allocator;
    let flow = purge14961_flow(&key);
    assert_eq!(
        alloc.holder_mask_for_flow(&flow),
        Some(1),
        "#14961: the purge's untracked release freed a reservation worker 0 \
         still holds — an over-release that hands a live worker's port to a \
         new flow"
    );
    assert_eq!(
        coordinator.tunnel_purge_reservations_released_total(),
        0,
        "a release that freed nothing (adopted reservation) must not be counted"
    );
    // The worker's own release is what finally frees it.
    crate::nat64::release_nat64_allocation_for_worker(
        &coordinator.forwarding.nat64,
        &key,
        nat,
        false,
        2_000,
        0,
    );
    let permit = crate::nat::PersistentNatPermit::AnyRemoteHost;
    assert_eq!(
        alloc
            .debug_persistent_lease_for_flow(&flow, permit)
            .map(|l| l.active_flows),
        Some(0),
        "the adopting worker's own release must retire the active reference"
    );
}

// ── #8015: a standalone reverse import is refused ────────────────────────
//
// A reverse entry is DERIVED state. Every legitimate reverse companion in the
// shared `synced` map is produced by `synthesized_synced_reverse_entry` riding
// with the forward it was derived from, so an entry that arrives already
// flagged `is_reverse` is either a redundant duplicate of one this node builds
// better, or — if its own forward was refused — a permit with nothing anchoring
// it, which a later delete of that forward cannot remove
// (`delete_synced_session_gen` derives the companion from the STORED forward,
// and there is none).
//
// WHAT MAKES THIS A MEASUREMENT AND NOT AN ASSERTION OF THE OBVIOUS. Leg (a)
// is the control and it carries the load: it re-measures the fact the whole
// simplification rests on — a FORWARD-only import leaves a COMPLETE PAIR, two
// entries, because the helper synthesizes and publishes the companion itself.
// Without leg (a) a refusal of every import at all would satisfy leg (b), and
// the cell would be green for a helper that had stopped importing sessions.
//
// PARENT-RED recipe: delete the `if entry.metadata.is_reverse { return ... }`
// early return in `upsert_synced_session`. Leg (b)'s outcome assertion fails
// (`Applied`, not `RejectedStandaloneReverse`) and its publish assertion fails
// with the lone reverse in the shared map. Target-count = 1 gate site.
#[test]
fn upsert_synced_session_refuses_standalone_reverse_8015() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );

    // (a) CONTROL — a forward-only import leaves a COMPLETE PAIR.
    let forward = synced_entry_port(1000, 0);
    let forward_key = forward.key.clone();
    let companion_key = reverse_session_key(&forward.key, forward.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(forward),
        SyncedImportOutcome::Applied,
        "an ordinary forward import must apply"
    );
    {
        let synced = coordinator.sessions.synced.lock().expect("shared sessions");
        assert_eq!(
            synced.len(),
            2,
            "a FORWARD-only import must leave TWO entries — the forward and the \
             companion the helper synthesizes for it. This is the fact the Go-side \
             deletion of the explicit reverse rests on, and it is also why the \
             #5674/#18687 cap is N local rows plus 2N imported entries (#8015)"
        );
        assert!(
            synced.contains_key(&forward_key),
            "the forward key must be published"
        );
        let companion = synced
            .get(&companion_key)
            .expect("the synthesized reverse companion must be published with its forward");
        assert!(
            companion.metadata.is_reverse,
            "the synthesized companion must carry is_reverse"
        );
    }

    // (b) SUBJECT — the same shape, arriving pre-flagged as a reverse, is
    // refused: not published, not fanned out, and reported with its own reason
    // token so the caller can tell it from a transport failure.
    let mut standalone = synced_entry_port(2000, 0);
    standalone.metadata.is_reverse = true;
    let standalone_key = standalone.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(standalone),
        SyncedImportOutcome::RejectedStandaloneReverse,
        "an import that arrives already flagged is_reverse has no forward to be \
         derived from and must be refused (#8015)"
    );
    assert_eq!(
        SyncedImportOutcome::RejectedStandaloneReverse.wire_error(),
        Some(format!(
            "{SYNCED_IMPORT_REFUSED_PREFIX}standalone-reverse"
        )),
        "the refusal must carry a stable wire token — Go discriminates a \
         SEMANTIC refusal from a transport failure on the token, and a transport \
         failure gates HA takeover-readiness (#5247)"
    );
    {
        let synced = coordinator.sessions.synced.lock().expect("shared sessions");
        assert!(
            !synced.contains_key(&standalone_key),
            "a refused standalone reverse must not be published; publishing it is \
             precisely the reverse-only orphan #8015 removes (#8015)"
        );
        assert_eq!(
            synced.len(),
            2,
            "the refusal must leave the map exactly as leg (a) left it"
        );
    }
    let pending = commands.lock().expect("commands");
    assert!(
        pending.iter().all(|cmd| cmd.synced_upsert().is_none()),
        "#18792 (P1): synced imports must not eagerly fan out UpsertSynced to worker queues"
    );
    drop(pending);
    {
        let synced = coordinator.sessions.synced.lock().expect("shared sessions");
        assert!(
            synced.contains_key(&forward_key),
            "the admitted forward must be published in shared_sessions"
        );
        assert!(
            synced.contains_key(&companion_key),
            "the synthesized companion must be published in shared_sessions WITH its \
             forward, at import and before any RG activation (#310/#8015/#18792)"
        );
    }
}

// #8015: the historical orphan scenario, driven end to end.
//
// A cap-rejected FORWARD followed by its separate `is_reverse=1` companion is
// exactly the sequence that used to leave a reverse-only entry: the cap gate is
// forward-only, so the companion skipped it and published with nothing to anchor
// it, and a later delete of that forward removed nothing because
// `delete_synced_session_gen` derives the companion from the STORED forward.
// Both halves are now refused, so the map is unchanged by the pair.
//
// The final leg re-measures the third fact the refiling rested on and that no
// later pass re-checked: a forward DELETE takes its synthesized companion with
// it and nothing else, so only the local row the 3N fixture seeds (#18687,
// #19130) remains.
//
// PARENT-RED recipe: delete the `is_reverse` early return in
// `upsert_synced_session`. The over-ceiling companion then publishes and the
// `synced_len_after == synced_len_before` assertion fails by exactly one entry —
// the "+1 orphan" by name.
#[test]
fn cap_rejected_forward_leaves_no_orphan_reverse_8015() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    const LOGICAL_CEILING: u16 = 1;
    coordinator.synced_import_cap_override.store(
        LOGICAL_CEILING as usize,
        std::sync::atomic::Ordering::Relaxed,
    );
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );

    // Fill the 3N aggregate cap with one local row plus one admitted forward
    // (which brings its companion): 1 local + 2 imported entries.
    seed_local_shared_rows(&coordinator, LOGICAL_CEILING);
    let seed = synced_entry_port(1000, 0);
    let seed_key = seed.key.clone();
    let seed_companion = reverse_session_key(&seed.key, seed.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(seed),
        SyncedImportOutcome::Applied
    );
    let synced_len_before = coordinator
        .sessions
        .synced
        .lock()
        .expect("shared sessions")
        .len();
    assert_eq!(
        synced_len_before, 3,
        "the local row plus imported pair must fill the 3N aggregate cap"
    );

    // The orphaning sequence: a NEW forward is cap-rejected, then the companion
    // the old Go mirror would have sent right behind it.
    let over = synced_entry_port(2000, 0);
    let over_key = over.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(over),
        SyncedImportOutcome::RejectedCapacity,
        "the over-ceiling forward must be cap-rejected — otherwise this cell is \
         not driving the scenario it is named for"
    );
    let mut trailing_reverse = synced_entry_port(2000, 0);
    trailing_reverse.key = reverse_session_key(&over_key, trailing_reverse.decision.nat);
    trailing_reverse.metadata.is_reverse = true;
    let trailing_key = trailing_reverse.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(trailing_reverse),
        SyncedImportOutcome::RejectedStandaloneReverse
    );

    {
        let synced = coordinator.sessions.synced.lock().expect("shared sessions");
        assert!(
            !synced.contains_key(&trailing_key),
            "the trailing companion of a cap-rejected forward must not publish — \
             it is the '+1 orphan' this change removes (#8015)"
        );
        assert_eq!(
            synced.len(),
            synced_len_before,
            "a cap-rejected forward and its trailing companion must leave the \
             shared map EXACTLY as they found it"
        );
    }

    // Fact 3, re-measured: a forward delete takes its synthesized companion.
    coordinator.delete_synced_session(seed_key.clone(), false);
    let synced = coordinator.sessions.synced.lock().expect("shared sessions");
    // #19130: the 3N fixture (#18687) seeds one local row; it is not part of
    // the pair and must survive the pair's delete.
    let local_seed = synced_entry_port(3000, 0).key;
    assert!(
        !synced.contains_key(&seed_key),
        "the forward must be removed by its own delete"
    );
    assert!(
        !synced.contains_key(&seed_companion),
        "a forward delete must take the synthesized companion with it — \
         `delete_synced_session_gen` derives it from the stored forward (#8015)"
    );
    assert!(
        synced.contains_key(&local_seed),
        "a forward delete must not take the unrelated local row the 3N fixture seeded"
    );
    assert_eq!(
        synced.len(),
        synced_len_before - 2,
        "forward delete must remove EXACTLY its pair, forward and companion, \
         leaving only the seeded local row: the pair is complete on the way in \
         and on the way out"
    );
}

// ---------------------------------------------------------------------------
// #9344: the owner-RG export's terminating bound.
//
// `max = 0` was the only COMPLETE request a caller could make, and it answers
// with the unbounded owner-RG session set — which crosses the Go control
// socket's 64 MiB response cap at roughly 7.8k sessions/worker on a six-worker
// box, so the HA cold prime fails permanently on a busy cluster.
//
// Paging is what replaces it, and before this change nothing here drove
// `max > 0` on this verb at all — which is how the primitive
// (`drain_session_deltas_fair`'s overflow bit) could be computed and thrown
// away into `_overflow` without a cell noticing.

/// A capped export must report that the window is INCOMPLETE, and a
/// CONTINUATION must drain the remainder of that same window without kicking
/// the workers again.
///
/// The two halves are one cell on purpose. `more = true` alone is a bit nobody
/// can act on if the only way to ask for the rest is a fresh export: a second
/// ordinary call runs phase 1 again and stacks ANOTHER full set on top of the
/// remainder, so the caller would assemble a window out of two different
/// instants. Since #5085 the receiver reconciles authoritatively against the
/// delimited window, so that is not a smaller bug than truncation, it is a
/// different one.
#[test]
fn owner_rg_export_pages_a_capped_window_without_rekicking_the_workers() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    let ack = handle.session_export_ack.clone();
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);

    // PAGE 1: an ordinary capped export. Kicks phase 1, waits for the ack.
    // (#9856: the 5 deltas ride the worker's dedicated export buffer tagged
    // with the kicked sequence — the window the collect path drains.)
    // #17127: page 1 enters through the v2 entry (as production does),
    // so its token is the one the continuation below must carry.
    let wait = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            3,
            false,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
        )
        .expect("kick page 1");
    assert_eq!(
        commands.lock().expect("commands").len(),
        1,
        "the first page must kick the workers — it is what PRODUCES the window"
    );
    let seq_after_page1 = coordinator.sessions.export_seq.load(Ordering::Relaxed);
    let export_buffer = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();
    for _ in 0..5 {
        export_buffer
            .push_export_open(seq_after_page1, SessionDeltaInfo::default())
            .expect("fixture fits");
    }
    ack.store(seq_after_page1, Ordering::Release);
    let (page1, more1) = wait.wait_and_collect().expect("page 1");
    assert_eq!(page1.len(), 3, "page 1 returns exactly the cap");
    assert!(
        more1,
        "5 deltas were produced and 3 drained, so the window is INCOMPLETE. \
         Without this bit the caller cannot tell a complete capped answer from \
         a truncated one, which is why max=0 was the only safe request"
    );

    // PAGE 2: a CONTINUATION carrying page 1's token (`wait.token()`).
    // It must kick nothing, consume no sequence, and not block on an
    // ack that will never come. Pre-#17127 this cell used the legacy
    // tokenless continuation (`continuation=true, token=None`), a
    // shape production never sends and which skipped the token check.
    let wait2 = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            3,
            true,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            wait.token().0,
            wait.token().1,
        )
        .expect("continuation kick");
    assert_eq!(
        commands.lock().expect("commands").len(),
        1,
        "a continuation must enqueue NO new export command — a second kick \
         produces a whole new set on top of the remainder and the caller ends up \
         with a window spanning two instants"
    );
    assert_eq!(
        coordinator.sessions.export_seq.load(Ordering::Relaxed),
        seq_after_page1,
        "a continuation must consume no export sequence"
    );
    let (page2, more2) = wait2.wait_and_collect().expect("page 2");
    assert_eq!(
        page2.len(),
        2,
        "the continuation drains the REMAINDER of the window page 1 opened"
    );
    assert!(
        !more2,
        "the buffers are empty, so the window is complete and the caller stops"
    );

    // The two pages ADD UP to the window. A paging protocol that loses or
    // duplicates across the seam is worse than no paging at all.
    assert_eq!(
        page1.len() + page2.len(),
        5,
        "the pages must partition the window exactly"
    );
    assert!(
        export_buffer.drain_export(usize::MAX).is_empty(),
        "nothing may be left behind once the caller has seen more=false"
    );
}

/// An UNCAPPED export drains everything and reports no remainder, which is the
/// pre-#9344 behaviour and the fallback for a Go caller talking to a helper
/// that predates the paging contract.
#[test]
fn owner_rg_export_uncapped_drains_everything_and_reports_no_more() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    let ack = handle.session_export_ack.clone();
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);

    // (#9856: deltas ride the worker's dedicated export buffer tagged with
    // the kicked sequence.)
    let wait = coordinator
        .kick_owner_rg_export_unpaged(&[1], 0)
        .expect("kick");
    let uncapped_seq = coordinator.sessions.export_seq.load(Ordering::Relaxed);
    let uncapped_buffer = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();
    for _ in 0..2500 {
        uncapped_buffer
            .push_export_open(uncapped_seq, SessionDeltaInfo::default())
            .expect("fixture fits");
    }
    ack.store(
        coordinator.sessions.export_seq.load(Ordering::Relaxed),
        Ordering::Release,
    );
    let (all, more) = wait.wait_and_collect().expect("uncapped export");
    assert_eq!(all.len(), 2500, "an uncapped export drains every delta");
    assert!(
        !more,
        "an uncapped export leaves nothing behind, so it must never report more \
         — the count is drained across several internal 1024-batches and an \
         INTERMEDIATE batch's overflow bit is true on every one of them, which \
         is the reading this must not take"
    );
}

/// A capped export whose cap happens to consume the window EXACTLY must report
/// no remainder.
///
/// This is the boundary the paging loop terminates on, and getting it wrong in
/// the safe-looking direction (report more) costs an extra round trip, while
/// getting it wrong in the other direction truncates. Neither is observable
/// from the two cells above, which cap strictly below and strictly above.
#[test]
fn owner_rg_export_exact_fit_reports_no_more() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    let ack = handle.session_export_ack.clone();
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);

    // (#9856: deltas ride the worker's dedicated export buffer tagged with
    // the kicked sequence.)
    let wait = coordinator
        .kick_owner_rg_export_unpaged(&[1], 4)
        .expect("kick");
    let exact_seq = coordinator.sessions.export_seq.load(Ordering::Relaxed);
    let exact_buffer = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();
    for _ in 0..4 {
        exact_buffer
            .push_export_open(exact_seq, SessionDeltaInfo::default())
            .expect("fixture fits");
    }
    ack.store(
        coordinator.sessions.export_seq.load(Ordering::Relaxed),
        Ordering::Release,
    );
    let (page, more) = wait.wait_and_collect().expect("exact-fit export");
    assert_eq!(page.len(), 4, "the cap consumed the whole window");
    assert!(
        !more,
        "the buffers are empty, so there is no remainder to page for"
    );
}

/// When the final entry is pushed before the worker publishes its ACK, an
/// exactly full page must report `more=true`; the next page is the terminal
/// probe after the ACK becomes visible.
#[test]
fn owner_rg_export_exact_cap_with_lagging_ack_reports_more() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands);
    let ack = handle.session_export_ack.clone();
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);

    let wait = coordinator
        .kick_owner_rg_export_unpaged(&[1], EXPORT_BUFFER_CAP_ENTRIES)
        .expect("kick");
    let sequence = coordinator.sessions.export_seq.load(Ordering::Relaxed);
    let export_buffer = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();
    for _ in 0..EXPORT_BUFFER_CAP_ENTRIES {
        export_buffer
            .push_export_open(sequence, SessionDeltaInfo::default())
            .expect("fixture fits");
    }

    // The worker's push-then-ACK ordering is deliberately split here: the
    // full page is available while the ACK still lags, so collection must
    // return a page and leave the window open for its terminal probe.
    let (page1, more1) = wait.wait_and_collect().expect("full page");
    assert_eq!(page1.len(), EXPORT_BUFFER_CAP_ENTRIES);
    assert!(more1, "a full page before ACK needs a terminal probe");
    assert_eq!(
        ack.load(Ordering::Acquire),
        0,
        "the fixture must leave the final ACK lagging the last push"
    );

    ack.store(sequence, Ordering::Release);
    // #17127: the terminal probe is a v2 continuation carrying page 1's
    // token, not the legacy tokenless continuation.
    let wait2 = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            EXPORT_BUFFER_CAP_ENTRIES,
            true,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            wait.token().0,
            wait.token().1,
        )
        .expect("terminal probe");
    let (page2, more2) = wait2.wait_and_collect().expect("terminal page");
    assert!(page2.is_empty(), "the first page drained the full window");
    assert!(!more2, "the probe observes the now-published ACK");
}

// ---------------------------------------------------------------------------
// #17127: the five #9856 v2 refusal arms. Before this change none had a
// test: the only token-carrying continuation cell was the happy path
// (`server/tests.rs`), and the Rust paging cells entered through the
// legacy tokenless continuation, which skipped the token check. Each
// cell below asserts `Err` (with the arm's message), `export_seq`
// unchanged, and the open window untouched — a refused kick must
// neither consume a sequence nor disturb a window a later valid
// continuation still drains.
// ---------------------------------------------------------------------------

/// Open a capped window on `coordinator` (worker 0 registered by the
/// caller) and collect page 1, leaving the remainder buffered. Returns
/// the page-1 wait (its `token()` is the window's token) and the
/// export buffer holding the remainder.
fn open_capped_window_17127(
    coordinator: &Coordinator,
    commands: &Arc<crate::afxdp::WorkerCommandQueue>,
) -> (
    crate::afxdp::OwnerRgExportWait,
    Arc<crate::afxdp::binding_state::ExportBufferState>,
) {
    let wait = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            3,
            false,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
        )
        .expect("kick page 1");
    assert_eq!(
        commands.lock().expect("commands").len(),
        1,
        "fixture: page 1 must kick the workers"
    );
    let seq = coordinator.sessions.export_seq.load(Ordering::Relaxed);
    let export_buffer = coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .export_buffer
        .clone();
    for _ in 0..5 {
        export_buffer
            .push_export_open(seq, SessionDeltaInfo::default())
            .expect("fixture fits");
    }
    coordinator
        .workers
        .records()
        .get(&0)
        .expect("worker 0")
        .handle
        .session_export_ack
        .store(seq, Ordering::Release);
    let (page1, more1) = wait.wait_and_collect().expect("page 1");
    assert_eq!(page1.len(), 3, "fixture: page 1 returns exactly the cap");
    assert!(more1, "fixture: the window must be incomplete after page 1");
    (wait, export_buffer)
}

/// Assert a refused v2 kick left `export_seq` and the open window
/// untouched: a valid continuation carrying `token` still drains the
/// 2-entry remainder and reports the window complete.
fn assert_window_untouched_17127(
    coordinator: &Coordinator,
    seq_before: u64,
    token: (u64, u64),
    export_buffer: &crate::afxdp::binding_state::ExportBufferState,
) {
    assert_eq!(
        coordinator.sessions.export_seq.load(Ordering::Relaxed),
        seq_before,
        "a refused kick must not consume an export sequence"
    );
    let wait = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            3,
            true,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            token.0,
            token.1,
        )
        .expect("valid continuation after refusal");
    let (page, more) = wait.wait_and_collect().expect("continuation page");
    assert_eq!(
        page.len(),
        2,
        "the open window must still hold the remainder after a refused kick"
    );
    assert!(!more, "the remainder drains the window to completion");
    assert!(
        export_buffer.drain_export(usize::MAX).is_empty(),
        "nothing may be left behind once the caller has seen more=false"
    );
}

#[test]
fn owner_rg_export_v2_refuses_unsupported_protocol_version_17127() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);
    let (wait, export_buffer) = open_capped_window_17127(&coordinator, &commands);
    let seq_before = coordinator.sessions.export_seq.load(Ordering::Relaxed);

    let err = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            3,
            true,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION + 1,
            wait.token().0,
            wait.token().1,
        )
        .err()
        .expect("unsupported version must be refused");
    assert!(err.contains("is unsupported"), "{err}");
    assert_window_untouched_17127(&coordinator, seq_before, wait.token(), &export_buffer);
}

#[test]
fn owner_rg_export_v2_refuses_zero_token_continuation_17127() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);
    let (wait, export_buffer) = open_capped_window_17127(&coordinator, &commands);
    let seq_before = coordinator.sessions.export_seq.load(Ordering::Relaxed);

    for (incarnation, sequence) in [(0, wait.token().1), (wait.token().0, 0), (0, 0)] {
        let err = coordinator
            .kick_owner_rg_export_v2(
                &[1],
                3,
                true,
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                incarnation,
                sequence,
            )
            .err()
            .expect("zero-token continuation must be refused");
        assert!(err.contains("requires nonzero"), "{err}");
    }
    assert_window_untouched_17127(&coordinator, seq_before, wait.token(), &export_buffer);
}

#[test]
fn owner_rg_export_v2_refuses_page1_with_token_17127() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);
    let (wait, export_buffer) = open_capped_window_17127(&coordinator, &commands);
    let seq_before = coordinator.sessions.export_seq.load(Ordering::Relaxed);

    for (incarnation, sequence) in [(wait.token().0, 0), (0, wait.token().1), wait.token()] {
        let err = coordinator
            .kick_owner_rg_export_v2(
                &[1],
                3,
                false,
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                incarnation,
                sequence,
            )
            .err()
            .expect("page 1 carrying a token must be refused");
        // A fresh kick over an open window would say BUSY; the token arm
        // must fire first, so the message pins the arm, not the BUSY arm.
        assert!(err.contains("must not carry a continuation token"), "{err}");
    }
    assert_window_untouched_17127(&coordinator, seq_before, wait.token(), &export_buffer);
}

#[test]
fn owner_rg_export_v2_refuses_continuation_with_no_open_window_17127() {
    let coordinator = Coordinator::new();
    let seq_before = coordinator.sessions.export_seq.load(Ordering::Relaxed);
    // No kick ever happened, so no window is open. The token is
    // well-formed (nonzero) so the refusal is the no-window arm, not
    // the zero-token arm.
    let err = coordinator
        .kick_owner_rg_export_v2(
            &[1],
            3,
            true,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            1,
            1,
        )
        .err()
        .expect("continuation with no open window must be refused");
    assert!(err.contains("no open window"), "{err}");
    assert_eq!(
        coordinator.sessions.export_seq.load(Ordering::Relaxed),
        seq_before,
        "a refused continuation must not consume an export sequence"
    );
    // The refusal opened nothing: a fresh kick still proceeds.
    let _wait = coordinator
        .kick_owner_rg_export_unpaged(&[], 0)
        .expect("fresh kick after refusal must proceed");
}

#[test]
fn owner_rg_export_v2_refuses_token_mismatch_17127() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);
    let (wait, export_buffer) = open_capped_window_17127(&coordinator, &commands);
    let seq_before = coordinator.sessions.export_seq.load(Ordering::Relaxed);
    let (incarnation, sequence) = wait.token();

    for (bad_incarnation, bad_sequence) in
        [(incarnation + 1, sequence), (incarnation, sequence + 1)]
    {
        let err = coordinator
            .kick_owner_rg_export_v2(
                &[1],
                3,
                true,
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                bad_incarnation,
                bad_sequence,
            )
            .err()
            .expect("mismatched continuation token must be refused");
        assert!(err.contains("token mismatch"), "{err}");
    }
    assert_window_untouched_17127(&coordinator, seq_before, wait.token(), &export_buffer);
}

fn snat_row_9514(port: u16) -> NatDecision {
    NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 95))),
        rewrite_src_port: Some(port),
        ..NatDecision::default()
    }
}

fn synced_with_nat_9514(key: SessionKey, nat: NatDecision, generation: u64) -> SyncedSessionEntry {
    let mut e = synced_entry_with_generation(generation);
    e.key = key;
    e.decision.nat = nat;
    e
}

/// A second session on the SAME steering row as `key`: the row carries no
/// remote endpoint, so differing only in the remote lands on it.
fn same_row_sibling_9514(key: &SessionKey) -> SessionKey {
    let mut k2 = key.clone();
    k2.dst_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 95));
    k2
}

// #13710 (D16-05): a same-key synced replacement that changes the NAT
// decision must retire the OLD synthesized reverse companion.

fn synced_13710_contains(coordinator: &Coordinator, key: &SessionKey) -> bool {
    coordinator
        .sessions
        .synced
        .lock()
        .expect("shared sessions")
        .contains_key(key)
}

#[test]
fn ha_same_key_replace_changing_nat_retires_old_reverse_companion_13710() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let (a, b) = (snat_row_9514(49530), snat_row_9514(49531));
    let old_reverse = reverse_session_key(&key, a);
    let new_reverse = reverse_session_key(&key, b);
    assert_ne!(
        old_reverse, new_reverse,
        "precondition: A and B derive different reverse keys"
    );

    let mut first = synced_with_nat_9514(key.clone(), a, 1);
    first.session_id = 1371001;
    coordinator.upsert_synced_session(first);
    assert!(
        synced_13710_contains(&coordinator, &old_reverse),
        "precondition: gen1 installs rev(A)"
    );

    let mut replacement = synced_with_nat_9514(key.clone(), b, 2);
    replacement.session_id = 1371002;
    coordinator.upsert_synced_session(replacement);
    assert!(
        !synced_13710_contains(&coordinator, &old_reverse),
        "#13710: replacing K's NAT decision must retire the orphaned rev(A) companion"
    );
    assert!(
        synced_13710_contains(&coordinator, &new_reverse),
        "the replacement must install rev(B)"
    );
    assert!(
        synced_13710_contains(&coordinator, &key),
        "the forward session must survive replacement"
    );

    coordinator.delete_synced_session(key.clone(), false);
    assert!(
        !synced_13710_contains(&coordinator, &old_reverse)
            && !synced_13710_contains(&coordinator, &new_reverse)
            && !synced_13710_contains(&coordinator, &key),
        "#13710: deleting the forward must leave no synced entries behind"
    );
}

#[test]
fn ha_same_key_replace_same_nat_keeps_reverse_companion_13710() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let a = snat_row_9514(49532);
    let reverse = reverse_session_key(&key, a);

    let mut first = synced_with_nat_9514(key.clone(), a, 1);
    first.session_id = 1371003;
    coordinator.upsert_synced_session(first);
    let mut refresh = synced_with_nat_9514(key.clone(), a, 2);
    refresh.session_id = 1371004;
    coordinator.upsert_synced_session(refresh);
    assert!(
        synced_13710_contains(&coordinator, &reverse),
        "#13710 control: a same-NAT refresh must keep its live reverse companion"
    );
}

// #9678: a peer-synced upsert for a flow this node forwards as a LOCAL session,
// while the owner RG is locally forwarding-active, must not touch the allocator
// or the shared maps. The worker refuses that replace; before the fix the
// coordinator's pre-publish reservation had already evicted the local flow's
// live allocation.
const RG_9678: i32 = 1;
const LOCAL_PORT_9678: u16 = 50010;
const PEER_PORT_9678: u16 = 50020;
const FLOW_SRC_PORT_9678: u16 = 40100;

fn snat_9678(port: u16) -> NatDecision {
    NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        rewrite_src_port: Some(port),
        ..NatDecision::default()
    }
}

/// True when a DIFFERENT flow can reserve `pool_port`, i.e. nothing live holds
/// it. A successful probe takes the port, so each probe uses its own flow and is
/// the last word on that port in its cell.
fn port_is_free_9678(coordinator: &Coordinator, probe_src_port: u16, pool_port: u16) -> bool {
    let probe = SessionKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 201)),
        src_port: probe_src_port,
        ..test_key()
    };
    crate::nat::reserve_synced_source_nat_allocation_untracked(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &probe,
        snat_9678(pool_port),
        false,
        None,
        2_000,
        crate::nat::SyncedSourceNatDomains::default(),
    )
}

fn peer_entry_9678() -> SyncedSessionEntry {
    let mut entry = reserve6600_entry(FLOW_SRC_PORT_9678, PEER_PORT_9678);
    entry.metadata.owner_rg_id = RG_9678;
    entry
}

/// A coordinator with one worker, RG_9678 locally active or not, and (when
/// `local_flow`) flow F forwarded locally on LOCAL_PORT_9678: allocated and
/// published to the shared maps as a local-origin session.
fn coordinator_9678(
    rg_active: bool,
    local_flow: bool,
) -> (Coordinator, Arc<crate::afxdp::WorkerCommandQueue>, SessionKey) {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let rg = if rg_active {
        active_ha_runtime(now_secs)
    } else {
        inactive_ha_runtime(0)
    };
    coordinator
        .ha
        .rg_runtime
        .store(Arc::new(BTreeMap::from([(RG_9678, rg)])));
    let key = peer_entry_9678().key;
    if local_flow {
        let mut local = reserve6600_entry(FLOW_SRC_PORT_9678, LOCAL_PORT_9678);
        local.origin = SessionOrigin::ForwardFlow;
        local.metadata.owner_rg_id = RG_9678;
        assert!(
            crate::nat::reserve_synced_source_nat_allocation_untracked(
                &coordinator.forwarding.iface_nat_allocators,
                &coordinator.forwarding.source_nat_rules,
                &local.key,
                local.decision.nat,
                false,
                None,
                1_000,
        crate::nat::SyncedSourceNatDomains::default(),
        ),
            "setup: the local flow must hold LOCAL_PORT_9678"
        );
        crate::afxdp::shared_ops::publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &local,
        );
    }
    (coordinator, commands, key)
}

fn shared_origin_9678(
    coordinator: &Coordinator,
    key: &SessionKey,
) -> Option<(SessionOrigin, NatDecision)> {
    coordinator
        .sessions
        .synced
        .lock()
        .expect("synced map")
        .get(key)
        .map(|entry| (entry.origin, entry.decision.nat))
}

fn queued_upsert_9678(commands: &Arc<crate::afxdp::WorkerCommandQueue>, key: &SessionKey) -> bool {
    commands
        .lock()
        .expect("commands")
        .iter()
        .any(|cmd| matches!(cmd, WorkerCommand::UpsertSynced(entry) if &entry.key == key))
}

#[test]
fn peer_upsert_keeps_a_locally_owned_flows_allocation_9678() {
    let (coordinator, commands, key) = coordinator_9678(true, true);
    coordinator.upsert_synced_session(peer_entry_9678());
    assert!(
        !port_is_free_9678(&coordinator, 40200, LOCAL_PORT_9678),
        "the peer upsert evicted the live local allocation: the locally forwarded flow's \
         translated port is free to be handed to another flow"
    );
    assert!(
        port_is_free_9678(&coordinator, 40201, PEER_PORT_9678),
        "the peer upsert left an Untracked reservation on its own port for a session no \
         worker will install"
    );
    assert_eq!(
        shared_origin_9678(&coordinator, &key),
        Some((SessionOrigin::ForwardFlow, snat_9678(LOCAL_PORT_9678))),
        "the shared maps must keep naming the local session, not the peer's decision"
    );
    assert!(
        !queued_upsert_9678(&commands, &key),
        "a peer upsert the worker must refuse is not fanned out"
    );
}

#[test]
fn peer_upsert_naming_an_occupied_port_keeps_the_local_allocation_9678() {
    let (coordinator, _commands, _key) = coordinator_9678(true, true);
    // Another flow already holds the port the peer names, so the reserve would
    // refuse; the eviction used to happen before that refusal.
    let other = SessionKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 202)),
        src_port: 40300,
        ..test_key()
    };
    assert!(crate::nat::reserve_synced_source_nat_allocation_untracked(
        &coordinator.forwarding.iface_nat_allocators,
        &coordinator.forwarding.source_nat_rules,
        &other,
        snat_9678(PEER_PORT_9678),
        false,
        None,
        1_500,
        crate::nat::SyncedSourceNatDomains::default(),
        ));
    coordinator.upsert_synced_session(peer_entry_9678());
    assert!(
        !port_is_free_9678(&coordinator, 40202, LOCAL_PORT_9678),
        "a peer upsert whose reservation is refused still freed the local flow's port"
    );
}

#[test]
fn peer_upsert_replaces_and_reserves_when_the_rg_is_not_locally_active_9678() {
    // Control: the gate is ownership, not "never reserve over a local entry".
    let (coordinator, commands, key) = coordinator_9678(false, true);
    coordinator.upsert_synced_session(peer_entry_9678());
    assert_eq!(
        shared_origin_9678(&coordinator, &key),
        Some((SessionOrigin::SyncImport, snat_9678(PEER_PORT_9678))),
        "with the RG not locally active the peer's session must replace the local one"
    );
    assert!(
        !queued_upsert_9678(&commands, &key),
        "#18792 (P1): replacing synced import publishes to shared authority without eager UpsertSynced fan-out"
    );
    assert!(
        !port_is_free_9678(&coordinator, 40203, PEER_PORT_9678),
        "the replacing import must reserve its translated port"
    );
}

#[test]
fn peer_upsert_still_reserves_on_an_active_node_with_no_local_flow_9678() {
    // Control: an active RG alone must not skip the #6600 pre-publish reservation.
    let (coordinator, commands, key) = coordinator_9678(true, false);
    coordinator.upsert_synced_session(peer_entry_9678());
    assert!(
        !queued_upsert_9678(&commands, &key),
        "#18792 (P1): synced import publishes to shared authority without eager UpsertSynced fan-out"
    );
    assert!(
        !port_is_free_9678(&coordinator, 40204, PEER_PORT_9678),
        "an import with no local session must still reserve before it publishes (#6600)"
    );
}

// #9714: under a dual-primary split a PEER delete must not tear down a flow this
// node forwards as a LOCAL session while that session's owner RG is locally
// active. The helper refuses before the kernel steering delete, the DNAT delete,
// the shared-map removal and the DeleteSynced fan-out, so nothing below happens.
// An authoritative delete of the same entry (an operator clear, GC, the tunnel
// purge) still deletes, and a peer delete with the RG inactive still deletes.
const RG_9714: i32 = 1;

struct Fixture9714 {
    coordinator: Coordinator,
    worker_a: Arc<crate::afxdp::WorkerCommandQueue>,
    worker_b: Arc<crate::afxdp::WorkerCommandQueue>,
    forward: SyncedSessionEntry,
    reverse_key: SessionKey,
}

/// Two workers; a LOCAL-origin forward session and its reverse published to the
/// shared maps with a DNAT steering hold; a session map descriptor present (-1,
/// so the kernel delete is attempted and recorded, never applied).
fn fixture_9714(rg_active: bool) -> Fixture9714 {
    fixture_9714_with_origin(rg_active, SessionOrigin::ForwardFlow)
}

/// `fixture_9714` with the forward entry's origin chosen by the cell.
fn fixture_9714_with_origin(rg_active: bool, origin: SessionOrigin) -> Fixture9714 {
    fixture_9714_with_owner_rg(rg_active, origin, RG_9714)
}

/// `fixture_9714_with_origin` with the ENTRY's owner RG chosen by the cell (#9714
/// F4). The RG map always carries `RG_9714` and `rg_active` says whether it is
/// forwarding; `owner_rg_id` is what the ENTRY claims. Passing 0 models an entry
/// whose owner could not be RESOLVED while a redundancy group is still forwarding —
/// the case `owner_rg_is_locally_active` failed open on, because it hard-requires
/// `owner_rg_id > 0`.
fn fixture_9714_with_owner_rg(
    rg_active: bool,
    origin: SessionOrigin,
    owner_rg_id: i32,
) -> Fixture9714 {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    let worker_a = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let worker_b = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(worker_a.clone())),
        None,
    );
    coordinator.workers.register(
        1,
        WorkerRuntimeRecord::for_test(test_worker_handle(worker_b.clone())),
        None,
    );
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let rg = if rg_active {
        active_ha_runtime(now_secs)
    } else {
        inactive_ha_runtime(0)
    };
    coordinator
        .ha
        .rg_runtime
        .store(Arc::new(BTreeMap::from([(RG_9714, rg)])));
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd { fd: -1 }),
            ..Default::default()
        }));

    let mut forward = reserve6600_entry(40714, 50714);
    forward.origin = origin;
    // What the ENTRY claims. The RG map above always carries RG_9714, so passing 0
    // here models an entry whose owner could not be RESOLVED while a redundancy
    // group is still forwarding — the #9714 F4 case.
    forward.metadata.owner_rg_id = owner_rg_id;
    forward.metadata.is_reverse = false;
    let reverse_key = reverse_session_key(&forward.key, forward.decision.nat);
    let mut reverse = forward.clone();
    reverse.key = reverse_key.clone();
    reverse.origin = SessionOrigin::ReverseFlow;
    reverse.metadata.is_reverse = true;
    for entry in [&forward, &reverse] {
        crate::afxdp::shared_ops::publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            entry,
        );
    }
    Fixture9714 {
        coordinator,
        worker_a,
        worker_b,
        forward,
        reverse_key,
    }
}

impl Fixture9714 {
    fn shared_has(&self, key: &SessionKey) -> bool {
        self.coordinator
            .sessions
            .synced
            .lock()
            .expect("synced map")
            .contains_key(key)
    }

    fn queued_delete(&self, key: &SessionKey) -> bool {
        [&self.worker_a, &self.worker_b].iter().any(|queue| {
            queue.lock().expect("commands").iter().any(|cmd| {
                matches!(
                    cmd,
                    WorkerCommand::DeleteSynced(k)
                        | WorkerCommand::DeleteLocalControl(k)
                        | WorkerCommand::DeleteLocalSibling(k)
                        if k == key
                )
            })
        })
    }

    fn steering_deleted(&self, writes: &[crate::afxdp::bpf_map::SessionMapWriteRecord]) -> bool {
        writes
            .iter()
            .any(|w| w.value.is_none() && w.key == self.forward.key)
    }
}

/// #9714 F4: owner RG 0 means the entry's owner could not be RESOLVED, not that the
/// entry has no owner. `owner_rg_is_locally_active` hard-required `owner_rg_id > 0`,
/// so a peer delete of such a LOCAL session was applied even while this node was
/// forwarding for a redundancy group — while the INSTALL side
/// (`synced_entry_allows_local_replace`) had already declined to clobber the same
/// entry. A delete guard weaker than the install guard it mirrors is #9714 through a
/// second door. Both guards now ask the install side's question.
///
/// THERE IS DELIBERATELY NO V6 TWIN, and the asymmetry is a decision rather than
/// an oversight. The v6 peer delete reaches identical code:
/// `delete_synced` with `SyncedDeleteMode::PEER` is one function over a `SessionKey` that carries
/// `addr_family` as a FIELD, `delete_synced_session_gen_marked` is its only
/// implementation, `handlers/sync_session.rs` its only call site, and the delete
/// handler contains no family branch at all. The predicate under test —
/// `synced_entry_allows_local_replace(ha_state, owner_rg_id, now_secs)` — takes no
/// key, no address and no family. A v6 copy of this cell would therefore feed the
/// same predicate the same arguments, and could not fail unless this cell also
/// failed: a fixture that is VALID and carries NO SIGNAL, which is worse than no
/// cell at all because it reads as coverage. The V4/V6 split that IS real lives on
/// the Go marking path, which has its own twins
/// (`TestAPeerV6BatchDeleteMarksEveryHelperRequest9714`). If a family branch is
/// ever added between the wire and this predicate, that argument dies and the twin
/// becomes required.
#[test]
fn a_peer_delete_of_a_live_local_session_with_an_unresolved_owner_rg_is_refused_9714() {
    let fixture = fixture_9714_with_owner_rg(true, SessionOrigin::ForwardFlow, 0);
    assert_eq!(
        fixture.forward.metadata.owner_rg_id, 0,
        "FIXTURE: this cell is about an UNRESOLVED owner; a non-zero owner is what the \
         acceptance cell below already covers, and the two must not collapse"
    );
    assert!(
        fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse_key),
        "FIXTURE: the local forward and reverse entries must be in the shared maps"
    );
    crate::afxdp::bpf_map::clear_session_map_writes();

    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, false);

    let writes = crate::afxdp::bpf_map::session_map_writes();
    // Properties COLLECTED, not asserted in sequence — see the acceptance cell for why
    // an outcome-first order hides every state property behind it from the matrix.
    let mut violations: Vec<String> = Vec::new();
    if outcome != SyncedDeleteOutcome::RefusedLocalOwned {
        violations.push(
            "a peer delete of a live LOCAL session whose owner RG is UNRESOLVED was applied: \
             owner 0 is unknown-not-absent, and the install guard already refuses it (#9714 F4)"
                .to_string(),
        );
    }
    if !(fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse_key)) {
        violations.push(
            "a peer delete removed the shared rows of an unresolved-owner local session"
                .to_string(),
        );
    }
    if fixture.steering_deleted(&writes) {
        violations.push(format!(
            "a peer delete deleted the steering row of an unresolved-owner local session, so its \
             packets stop forwarding while the session still exists. Writes: {writes:?}"
        ));
    }
    if fixture.queued_delete(&fixture.forward.key) {
        violations.push(
            "a peer delete fanned DeleteSynced out to the workers for an unresolved-owner local \
             session, dropping the sibling replicas"
                .to_string(),
        );
    }
    assert!(
        violations.is_empty(),
        "#9714 F4 unresolved owner: {} of 4 properties violated:\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

/// The CONTROL for the cell above, and the reason that cell can discriminate at all:
/// with NO redundancy group forwarding-active, owner 0 is NOT protected and the same
/// peer delete still applies. Without this, the refusal cell passes just as well
/// against a guard that refuses everything — which is the shape a correct-looking
/// fix and a broken one share.
#[test]
fn a_peer_delete_with_an_unresolved_owner_rg_and_no_active_group_still_deletes_9714() {
    let fixture = fixture_9714_with_owner_rg(false, SessionOrigin::ForwardFlow, 0);
    assert!(
        fixture.shared_has(&fixture.forward.key),
        "FIXTURE: the forward entry must start in the shared maps, or the assertion below is \
         vacuous"
    );
    crate::afxdp::bpf_map::clear_session_map_writes();

    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, false);

    assert_eq!(
        outcome,
        SyncedDeleteOutcome::Applied,
        "owner 0 was treated as protected with NO group forwarding-active: the guard must key on \
         whether this node is actually forwarding, not on the owner being unknown (#9714 F4)"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key),
        "the shared forward row survived a peer delete that nothing protected"
    );
}

// --- #9714 review round 2, finding 3: validate and remove the SAME entry. ---

/// Files `key` in the reverse-prewarm index the way the live path does, so a cell can
/// observe whether a removal un-filed it.
fn file_prewarm_9714(fixture: &Fixture9714, key: &SessionKey) {
    let mut index = fixture
        .coordinator
        .sessions
        .owner_rg_indexes
        .reverse_prewarm_sessions
        .lock()
        .expect("prewarm index");
    index.entry(RG_9714).or_default().insert(key.clone());
}

fn prewarm_filed_9714(fixture: &Fixture9714, key: &SessionKey) -> bool {
    let index = fixture
        .coordinator
        .sessions
        .owner_rg_indexes
        .reverse_prewarm_sessions
        .lock()
        .expect("prewarm index");
    index.values().any(|keys| keys.contains(key))
}

/// THE CELL THAT DISTINGUISHES THIS FIX FROM A STAMP: the predicate is shown the
/// entry that is ACTUALLY THERE, not the one the caller decided about.
///
/// A stamp validates a TOKEN and then trusts it, which leaves the same
/// check-to-removal window one step further along. Here the predicate runs inside the
/// lock hold that performs the removal, so it cannot be shown a stale entry.
#[test]
fn the_removal_predicate_sees_the_entry_that_replaced_the_original_9714() {
    let fixture = fixture_9714(false);
    let original = (fixture.forward.origin, fixture.forward.generation);

    // A DIFFERENT entry now occupies the key — the replacement the old
    // clone-then-release-then-remove could not notice.
    let mut replacement = fixture.forward.clone();
    replacement.origin = SessionOrigin::SyncImport;
    replacement.generation = 77;
    publish_shared_session(
        &fixture.coordinator.sessions.synced,
        &fixture.coordinator.sessions.nat,
        &fixture.coordinator.sessions.forward_wire,
        &fixture.coordinator.sessions.owner_rg_indexes,
        &replacement,
    );
    assert_ne!(
        original,
        (replacement.origin, replacement.generation),
        "FIXTURE: the replacement must DIFFER from the original, or \"saw the current entry\" and \
         \"saw the stale clone\" are the same observation and this cell proves nothing"
    );

    let mut seen: Option<(SessionOrigin, u64)> = None;
    let outcome = remove_shared_session_if(
        &fixture.coordinator.sessions.synced,
        &fixture.coordinator.sessions.nat,
        &fixture.coordinator.sessions.forward_wire,
        &fixture.coordinator.sessions.owner_rg_indexes,
        &fixture.forward.key,
        |current| {
            seen = Some((current.origin, current.generation));
            true
        },
    );

    assert_eq!(
        seen,
        Some((replacement.origin, replacement.generation)),
        "the predicate was shown the ORIGINAL entry rather than the replacement now occupying the \
         key — that is exactly the stale-decision window finding 3 exists to close (#9714 r2 F3)"
    );
    assert!(
        matches!(outcome, SharedRemoval::Removed(_)),
        "an accepting predicate must remove"
    );
}

/// A DECLINED removal mutates NOTHING — including the reverse-prewarm filing.
///
/// The un-filing is unconditional in the plain path (#7209: a key with no entry must
/// not stay filed) and used to run BEFORE the decision. Moving it after the decision
/// is a real semantic change, and this cell is what pins it: a decline leaves a LIVE
/// session behind, and un-filing a live session's prewarm entry strands it — the
/// activation prewarm skips a key it cannot find, so the filing must survive.
///
/// It asserts the PREMISE (the session is live AND filed before the call), not only
/// the conclusion. Without that, an empty index would make "unchanged" vacuously true.
#[test]
fn a_declined_removal_leaves_the_session_live_and_filed_9714() {
    let fixture = fixture_9714(false);
    let key = fixture.forward.key.clone();
    file_prewarm_9714(&fixture, &key);

    assert!(
        fixture.shared_has(&key),
        "FIXTURE: the session must be live before the declined removal"
    );
    assert!(
        prewarm_filed_9714(&fixture, &key),
        "FIXTURE: the key must be FILED before the declined removal, or the assertion below passes \
         against an empty index and measures nothing"
    );

    let outcome = remove_shared_session_if(
        &fixture.coordinator.sessions.synced,
        &fixture.coordinator.sessions.nat,
        &fixture.coordinator.sessions.forward_wire,
        &fixture.coordinator.sessions.owner_rg_indexes,
        &key,
        |_| false,
    );

    assert!(
        matches!(outcome, SharedRemoval::Declined),
        "the predicate declined"
    );
    assert!(
        fixture.shared_has(&key),
        "a DECLINED removal removed the entry anyway"
    );
    assert!(
        prewarm_filed_9714(&fixture, &key),
        "a DECLINED removal un-filed the reverse-prewarm entry of a session that is still LIVE. \
         The activation prewarm skips a key it cannot find, so the session would be stranded on \
         the failover path it exists to serve (#9714 r2 F3)"
    );
}

/// The CONTROL: an ACCEPTED removal still removes and still un-files, exactly as the
/// unconditional path did. Without this, a predicate wired to decline everything
/// would pass the cell above while silently breaking every delete in the process.
#[test]
fn an_accepted_removal_still_removes_and_unfiles_9714() {
    let fixture = fixture_9714(false);
    let key = fixture.forward.key.clone();
    file_prewarm_9714(&fixture, &key);
    assert!(
        prewarm_filed_9714(&fixture, &key),
        "FIXTURE: the key must be filed before the accepted removal"
    );

    let outcome = remove_shared_session_if(
        &fixture.coordinator.sessions.synced,
        &fixture.coordinator.sessions.nat,
        &fixture.coordinator.sessions.forward_wire,
        &fixture.coordinator.sessions.owner_rg_indexes,
        &key,
        |_| true,
    );

    assert!(
        matches!(outcome, SharedRemoval::Removed(_)),
        "the predicate accepted"
    );
    assert!(
        !fixture.shared_has(&key),
        "an accepted removal left the entry behind"
    );
    assert!(
        !prewarm_filed_9714(&fixture, &key),
        "an accepted removal left the key FILED, which is the #7209 strand: a filing with no \
         session behind it survives for the life of the process"
    );
}
/// #13672 (D11-06): cleanup must serialize with republishing a live session.
///
/// The removal blocks on the reverse-prewarm index after taking the shared
/// sessions lock. Publishing the replacement while cleanup is blocked must
/// not be able to interleave between the shared-map removal and index
/// un-file; otherwise the live replacement is left without its failover
/// candidate filing.
#[test]
fn remove_shared_session_if_serializes_prewarm_cleanup_with_republish_13672() {
    let fixture = fixture_9714(false);
    let key = fixture.forward.key.clone();
    let indexes = fixture.coordinator.sessions.owner_rg_indexes.clone();
    let synced = fixture.coordinator.sessions.synced.clone();
    let nat = fixture.coordinator.sessions.nat.clone();
    let forward_wire = fixture.coordinator.sessions.forward_wire.clone();
    let index_guard = indexes
        .reverse_prewarm_sessions
        .lock()
        .expect("prewarm index");
    let remove_fixture = fixture.forward.clone();
    let remove_indexes = indexes.clone();
    let remove_synced = synced.clone();
    let remove_nat = nat.clone();
    let remove_forward_wire = forward_wire.clone();
    let remove_key = key.clone();
    let remover = std::thread::spawn(move || {
        remove_shared_session_if(
            &remove_synced,
            &remove_nat,
            &remove_forward_wire,
            &remove_indexes,
            &remove_key,
            |_| true,
        )
    });

    // Pre-fix, removal dropped `shared_sessions` before blocking here, so
    // another publisher could install the replacement. With the fix, that
    // lock remains held until the index cleanup also completes.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut published_during_cleanup = false;
    loop {
        if let Ok(sessions) = synced.try_lock_shard_for_test(&key)
            && !sessions.contains_key(&key)
        {
            drop(sessions);
            let mut replacement = remove_fixture.clone();
            replacement.origin = SessionOrigin::SyncImport;
            replacement.generation = 88;
            publish_shared_session(&synced, &nat, &forward_wire, &indexes, &replacement);
            published_during_cleanup = true;
            break;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::yield_now();
    }
    drop(index_guard);
    assert!(
        matches!(remover.join().expect("remover"), SharedRemoval::Removed(_)),
        "the remover must complete its accepted removal"
    );
    let mut replacement = remove_fixture;
    replacement.origin = SessionOrigin::SyncImport;
    replacement.generation = 88;
    if !published_during_cleanup {
        publish_shared_session(&synced, &nat, &forward_wire, &indexes, &replacement);
        refresh_reverse_prewarm_owner_rg_indexes(
            &indexes.reverse_prewarm_sessions,
            &fixture.coordinator.forwarding,
            fixture.coordinator.dynamic_neighbors_ref(),
            None,
            Some(&replacement),
        );
    }
    assert!(
        fixture.shared_has(&key),
        "republishing must leave the replacement in the shared map"
    );
    assert!(
        prewarm_filed_9714(&fixture, &key),
        "an interleaved publish lost its reverse-prewarm filing during cleanup (#13672)"
    );
}

/// #9714 review round 2, finding 7: the stale-generation refusal is a DISTINCT
/// outcome from an applied delete, and this pair is the only thing that reaches it.
///
/// THE AXIS THIS CELL EXISTS FOR. Every other #9714 cell builds on
/// `reserve6600_entry`, which sets `generation: 0`, and the #2170 guard fires only
/// when BOTH the stored and the delete generation are non-zero. So the third enum
/// state that finding 7 introduced had no row at all — a state added by the fix,
/// with the fixture set pinned to the one value that cannot reach it.
#[test]
fn a_stale_generation_delete_is_refused_and_keeps_the_entry_9714() {
    // RG INACTIVE on purpose: ownership must not be what refuses here, or this cell
    // would pass for the wrong reason and duplicate the F4 pair.
    let fixture = fixture_9714(false);
    let mut newer = fixture.forward.clone();
    newer.generation = 9;
    crate::afxdp::shared_ops::publish_shared_session(
        &fixture.coordinator.sessions.synced,
        &fixture.coordinator.sessions.nat,
        &fixture.coordinator.sessions.forward_wire,
        &fixture.coordinator.sessions.owner_rg_indexes,
        &newer,
    );
    let before = fixture.coordinator.session_delete_stale_ignored_total();

    // A delete carrying an OLDER generation than the stored entry.
    fixture
        .coordinator
        .session_domain()
        .delete_synced_session_gen(fixture.forward.key.clone(), 3, false);

    assert_eq!(
        fixture.coordinator.session_delete_stale_ignored_total(),
        before + 1,
        "a delete older than the stored entry must be counted stale-ignored (#2170)"
    );
    assert!(
        fixture.shared_has(&fixture.forward.key),
        "a STALE delete removed the NEWER same-key entry the helper had already mirrored — the \
         outcome the #2170 guard exists to prevent, and the one finding 7 made distinguishable \
         from an applied delete instead of collapsing both onto `false` (#9714 r2 F7)"
    );
}

/// The CONTROL for the cell above: a delete whose generation is NEWER than the stored
/// entry still APPLIES. Without it, a guard that refused every generation-carrying
/// delete would pass the stale cell and silently stop honouring authoritative ones.
#[test]
fn a_newer_generation_delete_still_applies_9714() {
    let fixture = fixture_9714(false);
    let mut stored = fixture.forward.clone();
    stored.generation = 9;
    crate::afxdp::shared_ops::publish_shared_session(
        &fixture.coordinator.sessions.synced,
        &fixture.coordinator.sessions.nat,
        &fixture.coordinator.sessions.forward_wire,
        &fixture.coordinator.sessions.owner_rg_indexes,
        &stored,
    );
    assert!(
        fixture.shared_has(&fixture.forward.key),
        "FIXTURE: the generation-stamped entry must be stored, or the assertion below is vacuous"
    );
    let before = fixture.coordinator.session_delete_stale_ignored_total();

    fixture
        .coordinator
        .session_domain()
        .delete_synced_session_gen(fixture.forward.key.clone(), 11, false);

    assert_eq!(
        fixture.coordinator.session_delete_stale_ignored_total(),
        before,
        "a NEWER delete was counted as stale; the guard must order, not refuse"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key),
        "a delete newer than the stored entry did not apply"
    );
}

/// THE ACCEPTANCE CRITERION: a peer delete of a live local session whose owner RG
/// is locally active changes nothing.
#[test]
fn a_peer_delete_of_a_live_local_session_is_refused_9714() {
    let fixture = fixture_9714(true);
    assert!(
        fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse_key),
        "fixture: the local forward and reverse entries must be in the shared maps"
    );
    let refused_before = PEER_DELETE_REFUSED_LOCAL_OWNED.load(Ordering::Relaxed);
    crate::afxdp::bpf_map::clear_session_map_writes();

    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, false);

    let writes = crate::afxdp::bpf_map::session_map_writes();
    // PREMISES fail fast (a broken fixture makes the cell meaningless); PROPERTIES are
    // COLLECTED and reported together.
    //
    // This cell used to assert the reported outcome FIRST. A panicking assert ends a Rust
    // test, so any mutant that broke only the REPORTING masked all five state properties
    // behind it, and the matrix could not say whether the session had survived — the
    // `Fatalf`-first shape, sitting in the cell that decides whether #9714 is fixed. It
    // cost a real measurement: the F3d probe (delete the early refusal, leave the
    // under-lock predicate as the sole defence) reds this cell on "got ok=true" and
    // never reaches "were the shared rows kept?", which was the entire question.
    let mut violations: Vec<String> = Vec::new();
    if outcome != SyncedDeleteOutcome::RefusedLocalOwned {
        violations.push(
            "the refusal must be reported, or the handler answers ok and the Go side deletes its \
             mirror and DNAT rows for a flow the helper kept (#9714)"
                .to_string(),
        );
    }
    if !(fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse_key)) {
        violations.push(
            "a peer delete removed the shared rows of a live local session; bulk export would then \
             drop it and a later failover would lose the flow (#9714)"
                .to_string(),
        );
    }
    if fixture.steering_deleted(&writes) {
        violations.push(format!(
            "a peer delete removed the kernel steering row of a live local session; the non-owning \
             RSS queues then adjudicate its packets as new flows (#9714). Writes: {writes:?}"
        ));
    }
    if fixture.queued_delete(&fixture.forward.key) || fixture.queued_delete(&fixture.reverse_key) {
        violations.push(
            "a peer delete sent DeleteSynced to the workers; the sibling WorkerLocalImport replicas \
             count as peer-synced and would all be dropped (#9714)"
                .to_string(),
        );
    }
    if PEER_DELETE_REFUSED_LOCAL_OWNED.load(Ordering::Relaxed) <= refused_before {
        violations.push(
            "the refusal must be counted on the #9048 counter so a dual-primary split is visible"
                .to_string(),
        );
    }
    assert!(
        violations.is_empty(),
        "#9714 acceptance: {} of 6 properties violated:\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

/// An authoritative delete of the same entry (operator clear, GC, tunnel purge)
/// still deletes: the refusal is for the peer's say-so only.
#[test]
fn an_authoritative_delete_of_the_same_live_local_session_still_deletes_9714() {
    let fixture = fixture_9714(true);
    crate::afxdp::bpf_map::clear_session_map_writes();

    fixture
        .coordinator
        .session_domain()
        .delete_synced_session(fixture.forward.key.clone(), false);

    let writes = crate::afxdp::bpf_map::session_map_writes();
    assert!(
        !fixture.shared_has(&fixture.forward.key),
        "an authoritative delete (e.g. `clear security flow session`) must still remove the shared row"
    );
    assert!(
        fixture.steering_deleted(&writes),
        "an authoritative delete must still remove the kernel steering row. Writes: {writes:?}"
    );
    assert!(
        fixture.queued_delete(&fixture.forward.key),
        "an authoritative delete must still fan DeleteSynced out to the workers"
    );
}

/// Control: with the owner RG not locally active the peer delete is the ordinary
/// peer delete and removes everything, as before #9714.
#[test]
fn a_peer_delete_with_the_owner_rg_inactive_still_deletes_9714() {
    let fixture = fixture_9714(false);
    crate::afxdp::bpf_map::clear_session_map_writes();

    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, false);

    let writes = crate::afxdp::bpf_map::session_map_writes();
    assert_eq!(
        outcome,
        SyncedDeleteOutcome::Applied,
        "an applied peer delete reported a refusal; the Go side would keep mirror and DNAT rows \
         for a session the helper removed (#9714)"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse_key),
        "with the owner RG inactive this node does not own the flow, so the peer delete must remove the \
         shared rows"
    );
    assert!(
        fixture.steering_deleted(&writes),
        "with the owner RG inactive the peer delete must remove the kernel steering row. Writes: {writes:?}"
    );
    assert!(
        fixture.queued_delete(&fixture.forward.key),
        "with the owner RG inactive the peer delete must fan DeleteSynced out"
    );
}

/// Control: the refusal has the worker-side guard's scope. Only a LOCAL-origin
/// entry is this node's own flow; the peer's delete of a peer-synced entry applies
/// as it did before #9714, even with the owner RG locally active.
#[test]
fn a_peer_delete_of_a_peer_synced_session_still_deletes_with_the_owner_rg_active_9714() {
    let fixture = fixture_9714_with_origin(true, SessionOrigin::SyncImport);
    crate::afxdp::bpf_map::clear_session_map_writes();

    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, false);

    let writes = crate::afxdp::bpf_map::session_map_writes();
    assert_eq!(
        outcome,
        SyncedDeleteOutcome::Applied,
        "an applied peer delete reported a refusal; the Go side would keep mirror and DNAT rows \
         for a session the helper removed (#9714)"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse_key),
        "a peer delete of a PEER-SYNCED entry must remove the shared rows even with the owner RG \
         locally active; only a local-origin entry is this node's to keep (#9714)"
    );
    assert!(
        fixture.steering_deleted(&writes),
        "a peer delete of a peer-synced entry must remove the kernel steering row. Writes: {writes:?}"
    );
    assert!(
        fixture.queued_delete(&fixture.forward.key),
        "a peer delete of a peer-synced entry must fan DeleteSynced out"
    );
}

/// #9714 review F6: a marked delete of the REVERSE key of a live local forward is
/// refused too. The Go side deletes a flow's reverse companion as well, so a refusal
/// that exempted reverse entries would tear down the flow's reply direction.
#[test]
fn a_peer_delete_of_the_reverse_key_of_a_live_local_session_is_refused_9714() {
    let fixture = fixture_9714(true);
    crate::afxdp::bpf_map::clear_session_map_writes();

    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.reverse_key.clone(), SyncedDeleteMode::PEER, false);

    let writes = crate::afxdp::bpf_map::session_map_writes();
    // Properties COLLECTED, not asserted in sequence — see the acceptance cell for why
    // an outcome-first order hides every state property behind it from the matrix.
    let mut violations: Vec<String> = Vec::new();
    if outcome != SyncedDeleteOutcome::RefusedLocalOwned {
        violations.push(
            "a peer delete of the reverse key of a live local session must be refused and say so \
             (#9714)"
                .to_string(),
        );
    }
    if !(fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse_key)) {
        violations.push(
            "a peer delete of the REVERSE key removed a live local session's shared rows (#9714)"
                .to_string(),
        );
    }
    if writes
        .iter()
        .any(|w| w.value.is_none() && w.key == fixture.reverse_key)
    {
        violations.push(format!(
            "a peer delete of the reverse key removed its kernel steering row. Writes: {writes:?}"
        ));
    }
    if fixture.queued_delete(&fixture.forward.key) || fixture.queued_delete(&fixture.reverse_key) {
        violations.push(
            "a refused peer delete of the reverse key still sent DeleteSynced to the workers \
             (#9714)"
                .to_string(),
        );
    }
    assert!(
        violations.is_empty(),
        "#9714 F6 reverse key: {} of 5 properties violated:\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}
/// #9560 round 3: a coordinator delete whose worker fan-out is DROPPED raises that
/// worker's delete-drop epoch, for EITHER half.
///
/// Shared authority is removed before the fan-out, so nothing re-delivers a dropped
/// `DeleteSynced`: the worker keeps forwarding the revoked entry AND keeps its steering
/// claims, and those claims suppress every later delete of the rows. Round 2 checked only
/// the forward half's push result and discarded the reverse half's entirely.
#[test]
fn a_dropped_delete_half_raises_the_workers_delete_drop_epoch_9560() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );

    let entry = reserve6600_entry(40960, 50960);
    let key = entry.key.clone();
    let _ = coordinator.upsert_synced_session(entry);

    // EXACTLY ONE slot free, so the FORWARD half is queued and only the REVERSE half is
    // refused. Filling the queue completely would drop both, and then a check that reads
    // only the forward half's result would still raise the epoch — the cell would pass
    // against the very defect it exists to catch.
    {
        let mut pending = commands.lock().expect("commands");
        pending.clear();
        for _ in 0..(crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS - 1) {
            pending.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }

    let before = crate::afxdp::session_glue::session_delete_drop_epoch(0);
    coordinator.delete_synced_session_gen(key, 1, false);
    let after = crate::afxdp::session_glue::session_delete_drop_epoch(0);

    {
        let pending = commands.lock().expect("commands");
        assert_eq!(
            pending.len(),
            crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS,
            "fixture: the forward half must have taken the last slot, leaving the reverse \
             half as the ONLY refused push"
        );
    }
    assert!(
        after > before,
        "the REVERSE half's dropped DeleteSynced raised no epoch, so that worker never \
         reconciles: it keeps the revoked entry and its steering claims, and nothing \
         re-delivers the command (#9560 round 3). epoch {before} -> {after}"
    );
}

/// #9560 round 3: an HA import publishes as the COORDINATOR and CLAIMS the row it
/// writes.
///
/// Round 2 asserted the opposite here, on the reasoning that no worker teardown
/// releases a coordinator claim. That reasoning was right about the release and wrong
/// about the fix: leaving the row unowned kept the original #9560 defect alive in the
/// handoff window, where an aliased session's teardown deletes the row the imported
/// session is still using — and permanently so when every queued upsert is dropped.
/// Round 3 makes the coordinator an owner and releases its claim where the shared
/// authority it stood for is removed (`release_coordinator_session_rows`, called from
/// every `remove_shared_session` caller).
#[test]
fn an_ha_import_claims_its_steering_row_as_the_coordinator_9560() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let entry = reserve6600_entry(40960, 50960);
    let key = entry.key.clone();
    crate::afxdp::bpf_map::clear_session_map_writes();

    let _ = coordinator.upsert_synced_session(entry);

    let writes = crate::afxdp::bpf_map::session_map_writes();
    assert!(
        writes.iter().any(|w| w.value.is_some() && w.key == key),
        "control: the import must publish the entry's steering row, or the claim count below \
         observes nothing. Writes: {writes:?}"
    );
    assert_eq!(
        coordinator
            .steering_owners
            .owner_count(&crate::afxdp::bpf_map::session_map_row(&key)),
        1,
        "an HA import must CLAIM the steering row it publishes (#9560 round 3). Unowned, \
         an aliased session's teardown deletes it while the imported session still needs \
         it — the defect #9560 exists to close, surviving in the coordinator's handoff \
         window"
    );
}

/// #9900 F-093 (GPT-7): RG-activation fan-out collects LIVE queues only —
/// the reverse prewarm pushes to every queue it is given, so handing it a
/// dead worker's queue would feed (and eventually overflow-misattribute)
/// a queue no thread drains.
#[test]
fn activation_fan_out_collects_live_queues_only_9900() {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    let _shed_lock = crate::afxdp::worker_queue::SHED_TEST_LOCK
        .lock()
        .expect("shed test lock");

    fn fake_handle() -> crate::afxdp::types::WorkerHandle {
        crate::afxdp::types::WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
            commands: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
            session_export_ack: Arc::new(AtomicU64::new(0)),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
            cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
        }
    }

    let live = Arc::new(crate::afxdp::coordinator::WorkerRuntimeRecord::for_test(
        fake_handle(),
    ));
    let dead = Arc::new(crate::afxdp::coordinator::WorkerRuntimeRecord::for_test(
        fake_handle(),
    ));
    dead.handle
        .runtime_atomics
        .dead
        .store(true, Ordering::Relaxed);
    let records: BTreeMap<u32, Arc<crate::afxdp::coordinator::WorkerRuntimeRecord>> =
        BTreeMap::from([(5u32, dead), (6u32, live.clone())]);

    let shed_before =
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_SHED_TOTAL.load(Ordering::Relaxed);
    let live_commands = crate::afxdp::Coordinator::collect_live_worker_commands(&records);
    assert_eq!(live_commands.len(), 1, "only the live queue is collected");
    assert!(
        Arc::ptr_eq(&live_commands[0], &live.handle.commands),
        "the collected queue must be the live worker's"
    );
    assert_eq!(
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_SHED_TOTAL.load(Ordering::Relaxed),
        shed_before + 2,
        "one dead worker sheds two fan-outs (Refresh + prewarm)"
    );
}

/// #9752 round 3 item 4: a forward-only peer delete retires exactly the named
/// key — the reverse shared entry survives and no reverse `DeleteSynced` is
/// queued. The sender (a purge-retirement close) already decided every
/// companion; deriving here would destroy a session the purge deliberately
/// preserved. Production shape: the real peer-mode `delete_synced` on a
/// real Coordinator (shared maps + worker queues + session-map fd).
#[test]
fn forward_only_peer_delete_preserves_the_reverse_half_9752() {
    let fixture = fixture_9714_with_origin(false, SessionOrigin::SyncImport);
    assert!(
        fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse_key),
        "FIXTURE: forward and reverse must be in the shared maps"
    );
    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, true);
    assert_eq!(outcome, SyncedDeleteOutcome::Applied, "forward-only delete must apply");
    assert!(
        !fixture.shared_has(&fixture.forward.key),
        "forward-only delete must remove the named key"
    );
    assert!(
        fixture.shared_has(&fixture.reverse_key),
        "forward-only delete must preserve the reverse shared entry"
    );
    assert!(
        fixture.queued_delete(&fixture.forward.key),
        "forward-only delete must still queue DeleteSynced for the named key"
    );
    assert!(
        !fixture.queued_delete(&fixture.reverse_key),
        "forward-only delete must not queue DeleteSynced for the reverse key"
    );
}

/// Control: an ordinary peer delete still retires both halves.
#[test]
fn ordinary_peer_delete_retires_both_halves_9752() {
    let fixture = fixture_9714_with_origin(false, SessionOrigin::SyncImport);
    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, false);
    assert_eq!(outcome, SyncedDeleteOutcome::Applied, "ordinary delete must apply");
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse_key),
        "ordinary delete must remove both halves"
    );
    assert!(
        fixture.queued_delete(&fixture.forward.key) && fixture.queued_delete(&fixture.reverse_key),
        "ordinary delete must queue DeleteSynced for both halves"
    );
}

/// #9752 round 4 item 2: unknown-never-default AT the authoritative shared
/// install. A locally-originated PBR session's shared row is stamped, but the
/// Go receive memo never recorded it (nothing was ever received). After
/// demotion an old peer's stamp-less resend must NOT overwrite shared
/// authority with zeros — materialization forwards on this copy. Production
/// shape: the real `upsert_synced_session` on a real Coordinator (shared
/// maps + worker fan-out), over a locally-published stamped row.
#[test]
fn authoritative_shared_install_preserves_stamp_over_local_origin_9752() {
    let fixture = fixture_9714_with_origin(false, SessionOrigin::ForwardFlow);
    // Stamp the locally-published shared row (the state a PBR miss on this
    // node publishes at HA-publish time; the miss-side stamping itself is
    // pinned by the install-table stamp matrix).
    let (domain, check) = crate::session::install_table_identity("blue");
    {
        let mut synced = fixture
            .coordinator
            .sessions
            .synced
            .lock()
            .expect("synced map");
        let stored = synced
            .get_mut(&fixture.forward.key)
            .expect("forward row present");
        stored.decision.install_table_domain = domain;
        stored.decision.install_table_check = check;
    }
    // Old peer's resend: stamp absent, its own incarnation id.
    let mut resend = fixture.forward.clone();
    resend.origin = SessionOrigin::SyncImport;
    resend.decision.install_table_domain = 0;
    resend.decision.install_table_check = 0;
    resend.session_id = 99;
    resend.generation = 11;
    let _ = fixture.coordinator.upsert_synced_session(resend);
    let stored = fixture
        .coordinator
        .sessions
        .synced
        .lock()
        .expect("synced map")
        .get(&fixture.forward.key)
        .expect("shared row must survive a resend")
        .clone();
    assert_eq!(
        (
            stored.decision.install_table_domain,
            stored.decision.install_table_check
        ),
        (domain, check),
        "a stamp-less resend must not overwrite shared authority with zeros"
    );
}

/// Control: a new incarnation stating (0,0) applies it — no inheritance at
/// the shared install either.
#[test]
fn authoritative_shared_install_new_incarnation_applies_zero_9752() {
    let fixture = fixture_9714_with_origin(false, SessionOrigin::SyncImport);
    let (domain, check) = crate::session::install_table_identity("blue");
    {
        let mut synced = fixture
            .coordinator
            .sessions
            .synced
            .lock()
            .expect("synced map");
        let stored = synced
            .get_mut(&fixture.forward.key)
            .expect("forward row present");
        stored.decision.install_table_domain = domain;
        stored.decision.install_table_check = check;
        stored.session_id = 77;
    }
    let mut resend = fixture.forward.clone();
    resend.origin = SessionOrigin::SyncImport;
    resend.decision.install_table_domain = 0;
    resend.decision.install_table_check = 0;
    resend.session_id = 78;
    resend.generation = 11;
    let _ = fixture.coordinator.upsert_synced_session(resend);
    let stored = fixture
        .coordinator
        .sessions
        .synced
        .lock()
        .expect("synced map")
        .get(&fixture.forward.key)
        .expect("shared row must survive a resend")
        .clone();
    assert_eq!(
        (
            stored.decision.install_table_domain,
            stored.decision.install_table_check
        ),
        (0, 0),
        "a new incarnation stating (0,0) must apply it, not inherit"
    );
}
/// #9720: snapshot one worker's debt log as (kind, rgs, remaining) tuples.
/// Exact-content asserts are deterministic: the ids are surveyed-free, so no
/// other test records into these slots.
fn debt_shape_9720(
    worker_id: u32,
) -> Vec<(
    crate::afxdp::worker_queue::TransitionDebtKind,
    Vec<i32>,
    usize,
)> {
    crate::afxdp::worker_queue::transition_debt_for_test(worker_id)
        .ops()
        .iter()
        .map(|op| (op.kind(), op.rgs().to_vec(), op.remaining()))
        .collect()
}

/// #9720 STEP-0: drain a worker queue through `apply_worker_commands` until
/// empty, returning the OR of every pass's vacate flag plus all cancelled keys.
///
/// Bounded at 64 passes (4096 fillers / 256 budget = 16); exceeding it means
/// the queue is not draining. The loop condition is the QUEUE only — no
/// redrive helper — so these cells compile on the base revision (RED) and flip
/// green once the drain itself dispatches recorded transition debt at its
/// positional boundary (the final non-empty apply also runs the debt whose
/// countdown completes with the last slice, so no extra pass is needed).
fn drain_worker_commands_9720(
    commands: &Arc<crate::afxdp::WorkerCommandQueue>,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    worker_id: u32,
) -> (bool, Vec<SessionKey>) {
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut scratch = VecDeque::new();
    let mut vacated = false;
    let mut cancelled = Vec::new();
    for _ in 0..64 {
        if commands.lock().expect("commands").is_empty() {
            break;
        }
        let results = apply_worker_commands(
            commands,
            sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            forwarding,
            ha_state,
            &dynamic_neighbors,
            worker_id,
            &mut scratch,
        );
        vacated |= results.vacate_all_shared_exact_slots;
        cancelled.extend(results.cancelled_keys);
    }
    assert!(
        commands.lock().expect("commands").is_empty(),
        "fixture: the drain loop must empty the queue within 64 passes"
    );
    (vacated, cancelled)
}

/// #9720 STEP-0: fill one worker's queue with an inert filler, so the RG
/// transition fan-out below is REFUSED rather than queued.
///
/// `ForgetPptpCall` on an unknown handle is a no-op remove: it advances the
/// drain without touching sessions, origins or the vacate flag, so any
/// demote/vacate effect observed after the drain came from the transition
/// commands, not the filler.
fn fill_worker_queue_9720(commands: &Arc<crate::afxdp::WorkerCommandQueue>) {
    let mut pending = commands.lock().expect("commands");
    pending.clear();
    for _ in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
        pending.push_back(WorkerCommand::ForgetPptpCall(0xDEAD_BEEF));
    }
}

/// #9720 (DemoteOwnerRGS + VacateAllSharedExactSlots): an RG demotion applied
/// while the worker queue is at capacity must still flip the worker-local
/// origin and vacate the CoS slots once the queue drains.
///
/// RED on base: `update_ha_state` ignores the `push_bounded` refusal, the
/// stored state already reflects the demotion, and nothing re-drives the
/// dropped pair — the worker keeps a ForwardFlow origin and its stale slots.
#[test]
fn rg_demotion_at_full_queue_flips_origin_and_vacates_9720() {
    // #9720 review B4: worker ids 101+ are surveyed-free across the suite
    // (the 6961 transpose test registers 11, which this cell first used —
    // post-fix `register` clears the debt slot, so a shared id would flake).
    const W: u32 = 101;
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        W,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    // Clear-on-entry hygiene (review B6): this process runs 6100+ tests and
    // the debt array is process-global. The id is surveyed-free, so this is
    // belt-and-braces, not load-bearing.
    crate::afxdp::worker_queue::clear_transition_debt(W);

    // Worker-local session owned by RG 1 (mirrors
    // `apply_worker_commands_demote_owner_rg_rewrites_resolution_to_fabric_redirect`).
    let mut sessions = SessionTable::new();
    let key = test_key();
    let now_ns = monotonic_nanos();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        test_decision(),
        test_metadata(),
        SessionOrigin::ForwardFlow,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    // Seed RG 1 active, THEN fill: the seed's own activation fan-out must not
    // occupy the queue the demotion is refused by.
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("seed active HA state");
    fill_worker_queue_9720(&commands);

    let drops_before =
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed);
    let demote_before =
        crate::afxdp::worker_queue::HA_TRANSITION_DEMOTE_DROPPED.load(Ordering::Relaxed);
    let vacate_before =
        crate::afxdp::worker_queue::HA_TRANSITION_VACATE_DROPPED.load(Ordering::Relaxed);
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("demote RG 1");
    assert!(
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed)
            > drops_before,
        "fixture: the demotion fan-out must actually have been DROPPED at the \
         full queue — if it was queued, this cell tests the ordinary path"
    );
    // Post-fix pins: the refusal was counted per command type AND recorded
    // as this worker's debt (exact content — the id is surveyed-free, so no
    // other test can record into this slot concurrently).
    assert!(
        crate::afxdp::worker_queue::HA_TRANSITION_DEMOTE_DROPPED.load(Ordering::Relaxed)
            > demote_before,
        "the refused Demote must be counted per command type (#9720)"
    );
    assert!(
        crate::afxdp::worker_queue::HA_TRANSITION_VACATE_DROPPED.load(Ordering::Relaxed)
            > vacate_before,
        "the refused Vacate must be counted per command type (#9720)"
    );
    assert_eq!(
        debt_shape_9720(W),
        vec![
            (
                crate::afxdp::worker_queue::TransitionDebtKind::Demote,
                vec![1],
                crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS,
            ),
            (
                crate::afxdp::worker_queue::TransitionDebtKind::Vacate,
                Vec::new(),
                crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS,
            ),
        ],
        "the refused pair must be recorded as this worker's debt, positioned after the full backlog (#9720)"
    );

    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_ns / 1_000_000_000))]);
    let (vacated, cancelled) = drain_worker_commands_9720(
        &commands,
        &mut sessions,
        &coordinator.forwarding,
        &ha_state,
        W,
    );

    assert_eq!(
        cancelled,
        vec![key.clone()],
        "the worker must have run the dropped DemoteOwnerRGS for RG 1 (#9720)"
    );
    assert!(
        vacated,
        "the worker must have run the dropped VacateAllSharedExactSlots (#9720)"
    );
    // The issue's contract is origin-flipped + slot-vacated (above): the
    // re-resolved DISPOSITION is a forwarding-policy detail of this fixture
    // (ha_tests metadata rides fabric_ingress=true, unlike the session_glue
    // mirror that pins FabricRedirect) and is pinned for its own fixture by
    // `apply_worker_commands_demote_owner_rg_rewrites_resolution_to_fabric_redirect`.
    let (_, origin) = sessions
        .lookup_with_origin(&key, now_ns, 0x10)
        .expect("demoted session");
    assert!(
        origin.is_peer_synced(),
        "demotion must flip the worker-local origin (#9720)"
    );
    // Redrive-once (review B10): the drain consumed the debt; nothing
    // lingers to replay onto a later pass.
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "the drain must consume the debt exactly once (#9720)"
    );
}

/// #9720 (RefreshOwnerRGS): an RG activation applied while the worker queue is
/// at capacity must still refresh the worker's sessions once the queue drains.
///
/// RED on base: the `RefreshOwnerRGS` refusal is ignored and the activation is
/// never re-driven, so the split-RG reverse entry keeps its stale
/// FabricRedirect instead of rewriting to ForwardCandidate.
#[test]
fn rg_activation_at_full_queue_refreshes_worker_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 102;
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        W,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    // Clear-on-entry hygiene (review B6; see demote cell).
    crate::afxdp::worker_queue::clear_transition_debt(W);

    // Split-RG reverse entry owned by RG 2 (mirrors
    // `apply_worker_commands_refresh_split_reverse_owner_rg_rewrites_to_forward_candidate`).
    let mut sessions = SessionTable::new();
    let forward_key = test_key();
    let reverse_key = reverse_session_key(&forward_key, test_decision().nat);
    let now_ns = monotonic_nanos();
    assert!(sessions.install_with_protocol_with_origin(
        reverse_key.clone(),
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::FabricRedirect,
                local_ifindex: 0,
                egress_ifindex: 21,
                tx_ifindex: 21,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2))),
                neighbor_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
                src_mac: Some([0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]),
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: test_decision().nat.reverse(
                forward_key.src_ip,
                forward_key.dst_ip,
                forward_key.src_port,
                forward_key.dst_port,
            ),
            install_table_domain: 0,
            install_table_check: 0,
        },
        SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false,
            ingress_zone: 2,
            egress_zone: 1,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 2,
            fabric_ingress: false,
            is_reverse: true,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        SessionOrigin::SyncImport,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    // Seed RG 2 inactive (no fan-out from empty), THEN fill.
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 2,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("seed inactive HA state");
    fill_worker_queue_9720(&commands);

    let drops_before =
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed);
    let refresh_before =
        crate::afxdp::worker_queue::HA_TRANSITION_REFRESH_DROPPED.load(Ordering::Relaxed);
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 2,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("activate RG 2");
    assert!(
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed)
            > drops_before,
        "fixture: the activation fan-out must actually have been DROPPED at the \
         full queue — if it was queued, this cell tests the ordinary path"
    );
    // Post-fix pins: counted per command type AND recorded as debt.
    assert!(
        crate::afxdp::worker_queue::HA_TRANSITION_REFRESH_DROPPED.load(Ordering::Relaxed)
            > refresh_before,
        "the refused Refresh must be counted per command type (#9720)"
    );
    assert_eq!(
        debt_shape_9720(W),
        vec![(
            crate::afxdp::worker_queue::TransitionDebtKind::Refresh,
            vec![2],
            crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS,
        )],
        "the refused Refresh must be recorded as this worker's debt, positioned after the full backlog (#9720)"
    );

    let ha_state = BTreeMap::from([(2, active_ha_runtime(now_ns / 1_000_000_000))]);
    let _ = drain_worker_commands_9720(
        &commands,
        &mut sessions,
        &coordinator.forwarding,
        &ha_state,
        W,
    );

    let (lookup, origin) = sessions
        .lookup_with_origin(&reverse_key, now_ns, 0x10)
        .expect("refreshed reverse session");
    assert!(origin.is_peer_synced());
    assert_eq!(
        lookup.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "the worker must have run the dropped RefreshOwnerRGS for RG 2 (#9720)"
    );
    assert_eq!(lookup.decision.resolution.egress_ifindex, 6);
    // Redrive-once (review B10).
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "the drain must consume the debt exactly once (#9720)"
    );
}

/// #9720 control: with room in the queue the demotion fan-out is queued
/// (not dropped) and the drain applies it — the fix must leave this path
/// unchanged.
#[test]
fn rg_transition_with_room_is_unchanged_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 103;
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        W,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    // Clear-on-entry hygiene (parent SPARK-F4; see demote cell).
    crate::afxdp::worker_queue::clear_transition_debt(W);

    let mut sessions = SessionTable::new();
    let key = test_key();
    let now_ns = monotonic_nanos();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        test_decision(),
        test_metadata(),
        SessionOrigin::ForwardFlow,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("seed active HA state");
    commands.lock().expect("commands").clear();

    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("demote RG 1");

    // Control: nothing dropped — both commands are IN the queue.
    {
        let pending = commands.lock().expect("commands");
        assert!(
            pending.iter().any(|command| matches!(
                command,
                WorkerCommand::DemoteOwnerRGS { owner_rgs } if owner_rgs == &vec![1]
            )),
            "control: DemoteOwnerRGS must be queued when the queue has room"
        );
        assert!(
            pending
                .iter()
                .any(|command| matches!(command, WorkerCommand::VacateAllSharedExactSlots)),
            "control: VacateAllSharedExactSlots must be queued when the queue has room"
        );
    }

    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_ns / 1_000_000_000))]);
    let (vacated, cancelled) = drain_worker_commands_9720(
        &commands,
        &mut sessions,
        &coordinator.forwarding,
        &ha_state,
        W,
    );
    assert_eq!(cancelled, vec![key.clone()]);
    assert!(vacated);
    let (_, origin) = sessions
        .lookup_with_origin(&key, now_ns, 0x10)
        .expect("demoted session");
    assert!(origin.is_peer_synced());
    // Post-fix pin: the room path records NO debt — the commands travelled
    // in-band, so the out-of-band slot must stay empty.
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "control: no debt may be recorded when the queue has room (#9720)"
    );
}

/// #9720 (partial fan-out, 9560-style): with EXACTLY ONE slot free the demotion
/// pair splits — `DemoteOwnerRGS` takes the last slot and
/// `VacateAllSharedExactSlots` is refused. The queued half must apply AND the
/// refused half must be re-driven.
///
/// RED on base in the vacate half only: the refused Vacate is silently lost
/// while the queued Demote applies. A fix that redrove Demote but not Vacate
/// would still fail here, which the full-queue cell cannot distinguish.
#[test]
fn rg_demotion_with_one_slot_free_splits_and_redrives_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 104;
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        W,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    // Clear-on-entry hygiene (review B6; see demote cell).
    crate::afxdp::worker_queue::clear_transition_debt(W);

    let mut sessions = SessionTable::new();
    let key = test_key();
    let now_ns = monotonic_nanos();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        test_decision(),
        test_metadata(),
        SessionOrigin::ForwardFlow,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("seed active HA state");
    // EXACTLY ONE slot free, so the Demote half is queued and only the Vacate
    // half is refused. Filling completely would drop both, and then a fix
    // that redrove only Demote would still pass — the cell would not test
    // what it names.
    {
        let mut pending = commands.lock().expect("commands");
        pending.clear();
        for _ in 0..(crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS - 1) {
            pending.push_back(WorkerCommand::ForgetPptpCall(0xDEAD_BEEF));
        }
    }

    let drops_before =
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed);
    let vacate_before =
        crate::afxdp::worker_queue::HA_TRANSITION_VACATE_DROPPED.load(Ordering::Relaxed);
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("demote RG 1");
    assert!(
        crate::afxdp::worker_queue::WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed)
            > drops_before,
        "fixture: the Vacate half must actually have been DROPPED"
    );
    // Fixture shape: the Demote half took the last slot; the Vacate half is
    // nowhere in the queue.
    {
        let pending = commands.lock().expect("commands");
        assert_eq!(
            pending.len(),
            crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS,
            "fixture: the Demote half must have taken the last slot"
        );
        assert!(
            pending.iter().any(|command| matches!(
                command,
                WorkerCommand::DemoteOwnerRGS { owner_rgs } if owner_rgs == &vec![1]
            )),
            "fixture: the queued half must be the Demote"
        );
        assert!(
            !pending
                .iter()
                .any(|command| matches!(command, WorkerCommand::VacateAllSharedExactSlots)),
            "fixture: the refused half (Vacate) must NOT be in the queue"
        );
    }
    // Post-fix pins: only the Vacate half was refused — counted, and the
    // ONLY debt recorded (no Demote debt: that half travelled in-band).
    assert!(
        crate::afxdp::worker_queue::HA_TRANSITION_VACATE_DROPPED.load(Ordering::Relaxed)
            > vacate_before,
        "the refused Vacate half must be counted per command type (#9720)"
    );
    assert_eq!(
        debt_shape_9720(W),
        vec![(
            crate::afxdp::worker_queue::TransitionDebtKind::Vacate,
            Vec::new(),
            crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS,
        )],
        "only the refused Vacate half may be recorded as debt (#9720)"
    );

    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_ns / 1_000_000_000))]);
    let (vacated, cancelled) = drain_worker_commands_9720(
        &commands,
        &mut sessions,
        &coordinator.forwarding,
        &ha_state,
        W,
    );

    assert_eq!(
        cancelled,
        vec![key.clone()],
        "the queued Demote half must apply"
    );
    assert!(vacated, "the refused Vacate half must be re-driven (#9720)");
    let (_, origin) = sessions
        .lookup_with_origin(&key, now_ns, 0x10)
        .expect("demoted session");
    assert!(origin.is_peer_synced());
    // Redrive-once (review B10).
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "the drain must consume the debt exactly once (#9720)"
    );
}

/// #9720 white-box / R3-delivery (parent GPT-2): debt dispatches even when
/// the queue is EMPTY, without another enqueue.
///
/// The producer records after releasing the queue lock, so a deschedule in
/// between lets the worker drain-all first: debt-with-empty-queue is
/// REACHABLE in production (v2's "unreachable" proof was wrong). Record
/// directly with a zero countdown, leave the queue empty, run ONE apply:
/// the debt dispatches, the slot is empty afterwards, and the epoch that
/// schedules the production apply advanced. The production gate decision
/// itself is pinned by the truth table + wiring guard in
/// worker_queue_tests.rs.
#[test]
fn empty_queue_with_debt_dispatches_positionally_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 105;
    crate::afxdp::worker_queue::clear_transition_debt(W);

    let mut sessions = SessionTable::new();
    let key = test_key();
    let now_ns = monotonic_nanos();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        test_decision(),
        test_metadata(),
        SessionOrigin::ForwardFlow,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let epoch_before = crate::afxdp::worker_queue::transition_debt_epoch(W);
    crate::afxdp::worker_queue::record_transition_debt(W, &[1], &[], true, 0);
    assert!(
        crate::afxdp::worker_queue::transition_debt_epoch(W) > epoch_before,
        "recording debt must advance the epoch that schedules the worker (#9720 R3)"
    );
    assert!(
        commands.lock().expect("commands").is_empty(),
        "fixture: the queue stays empty — only the out-of-band slot is set"
    );

    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_ns / 1_000_000_000))]);
    let results = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &test_forwarding_state_with_fabric(),
        &ha_state,
        &Arc::new(ShardedNeighborMap::new()),
        W,
        &mut VecDeque::new(),
    );

    assert_eq!(
        results.cancelled_keys,
        vec![key.clone()],
        "debt Demote must dispatch on an empty queue (#9720)"
    );
    assert!(
        results.vacate_all_shared_exact_slots,
        "debt Vacate must dispatch on an empty queue (#9720)"
    );
    assert!(
        !results.commands_backlogged,
        "no slice was taken, so no backlog may be reported"
    );
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "one apply must consume the debt exactly once (#9720)"
    );
    let (_, origin) = sessions
        .lookup_with_origin(&key, now_ns, 0x10)
        .expect("demoted session");
    assert!(origin.is_peer_synced());
}

/// #9720 R1 (parent GPT-1 killer): the backlog holds a REAL accepted reverse
/// `UpsertSynced` (stale FabricRedirect) when the activation Refresh is
/// refused. Reverses install verbatim (no re-resolution), so the Refresh must
/// dispatch AFTER the backlog drains — dispatch-ahead refreshes-or-misses and
/// the stale install lands last.
///
/// RED on v2 (dispatch-ahead): ends FabricRedirect. GREEN when the debt
/// dispatches positionally after its backlog.
#[test]
fn queued_stale_reverse_upsert_healed_by_positioned_refresh_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 106;
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        W,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    crate::afxdp::worker_queue::clear_transition_debt(W);

    // Stale reverse entry, accepted into the backlog BEFORE the transition
    // (mirrors the refresh-cell install, as a queued UpsertSynced).
    let forward_key = test_key();
    let reverse_key = reverse_session_key(&forward_key, test_decision().nat);
    let stale_reverse = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: reverse_key.clone(),
    decision: SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::FabricRedirect,
            local_ifindex: 0,
            egress_ifindex: 21,
            tx_ifindex: 21,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2))),
            neighbor_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            src_mac: Some([0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: test_decision().nat.reverse(
            forward_key.src_ip,
            forward_key.dst_ip,
            forward_key.src_port,
            forward_key.dst_port,
        ),
        install_table_domain: 0,
        install_table_check: 0,
    },
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 2,
            egress_zone: 1,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 2,
            fabric_ingress: false,
            is_reverse: true,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
        nat_scope_ifindex: None, },
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    let now_ns = monotonic_nanos();

    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 2,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("seed inactive HA state");
    // Backlog: fillers plus the REAL upsert in the last slot (accepted).
    {
        let mut pending = commands.lock().expect("commands");
        pending.clear();
        for _ in 0..(crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS - 1) {
            pending.push_back(WorkerCommand::ForgetPptpCall(0xDEAD_BEEF));
        }
        pending.push_back(WorkerCommand::UpsertSynced(stale_reverse));
    }
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 2,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("activate RG 2");

    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::from([(2, active_ha_runtime(now_ns / 1_000_000_000))]);
    let _ = drain_worker_commands_9720(
        &commands,
        &mut sessions,
        &coordinator.forwarding,
        &ha_state,
        W,
    );

    let (lookup, origin) = sessions
        .lookup_with_origin(&reverse_key, now_ns, 0x10)
        .expect("reverse session installed by the backlog");
    assert!(origin.is_peer_synced());
    assert_eq!(
        lookup.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "the refused Refresh must heal the stale queued reverse AFTER it installs (#9720 R1)"
    );
    assert_eq!(lookup.decision.resolution.egress_ifindex, 6);
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "the drain must consume the debt exactly once (#9720)"
    );
}

/// #9720 R2 (parent SPARK-F1 twin): the backlog holds a REAL accepted forward
/// `UpsertSynced` (standby-shape ForwardCandidate) when the demotion is
/// refused. True FIFO demotes it; dispatch-ahead demotes an empty table and
/// the local-shape install lands last, never flipped.
///
/// RED on v2: ends ForwardCandidate + un-cancelled. GREEN when the debt
/// dispatches positionally after its backlog.
///
/// Fixture note (parent O6): metadata rides fabric_ingress=false (mirroring
/// `apply_worker_commands_demote_owner_rg_rewrites_resolution_to_fabric_redirect`),
/// which is what makes the FabricRedirect rewrite achievable — the ha_tests
/// default metadata (fabric_ingress=true) keeps HAInactive un-rewritten.
#[test]
fn queued_forward_upsert_demoted_by_positioned_demote_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 107;
    let mut coordinator = Coordinator::new();
    // #12252: this transition must start from a live forward candidate. Without
    // the route and neighbor, re-resolution correctly remains NoRoute and this
    // cell cannot exercise the FabricRedirect rewrite.
    let mut forwarding = test_forwarding_state_with_fabric();
    forwarding.connected_v4.push(ConnectedRouteV4 {
        prefix: PrefixV4::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 80, 0), 24).unwrap()),
        host: Ipv4Addr::new(172, 16, 80, 8),
        ifindex: 12,
        tunnel_endpoint_id: 0,
        table: "inet.0".to_string(),
    });
    forwarding.neighbors.insert(
        (12, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))),
        NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x77],
        },
    );
    coordinator.set_forwarding_for_test(forwarding);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        W,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    crate::afxdp::worker_queue::clear_transition_debt(W);

    let key = test_key();
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let live_resolution =
        crate::afxdp::session_glue::lookup_forwarding_resolution_for_session_without_cache(
            &coordinator.forwarding,
            &Arc::new(ShardedNeighborMap::new()),
            &flow,
            test_decision(),
        )
        .resolution;
    assert_eq!(
        live_resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "fixture: the destination must resolve through the seeded live route and neighbor",
    );
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let inactive_ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_secs))]);
    let inactive_resolution = crate::afxdp::forwarding::enforce_ha_resolution_snapshot(
        &coordinator.forwarding,
        &inactive_ha_state,
        now_secs,
        live_resolution,
    );
    let pre_demote_redirect = crate::afxdp::session_glue::redirect_session_via_fabric_if_needed(
        &coordinator.forwarding,
        inactive_resolution,
        false,
        test_metadata().ingress_zone,
    );
    assert_eq!(
        pre_demote_redirect.disposition,
        ForwardingDisposition::FabricRedirect,
        "fixture: inactive HA enforcement must turn the live candidate into a FabricRedirect",
    );
    let forward_upsert = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
    decision: test_decision(),
        metadata: SessionMetadata { forward_wire_alias_origin: false, fabric_ingress: false,
        nat_scope_ifindex: None,
        ..test_metadata() },
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };

    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            ..HAGroupStatus::default()
        }])
        .expect("seed active HA state");
    {
        let mut pending = commands.lock().expect("commands");
        pending.clear();
        for _ in 0..(crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS - 1) {
            pending.push_back(WorkerCommand::ForgetPptpCall(0xDEAD_BEEF));
        }
        pending.push_back(WorkerCommand::UpsertSynced(forward_upsert));
    }
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            ..HAGroupStatus::default()
        }])
        .expect("demote RG 1");

    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_ns / 1_000_000_000))]);
    let (vacated, cancelled) = drain_worker_commands_9720(
        &commands,
        &mut sessions,
        &coordinator.forwarding,
        &ha_state,
        W,
    );

    assert_eq!(
        cancelled,
        vec![key.clone()],
        "the positioned Demote must cancel the queued install (#9720 R2)"
    );
    assert!(vacated, "the refused Vacate must be re-driven (#9720 R2)");
    let (lookup, origin) = sessions
        .lookup_with_origin(&key, now_ns, 0x10)
        .expect("upserted session");
    assert!(origin.is_peer_synced());
    assert_eq!(
        lookup.decision.resolution.disposition,
        ForwardingDisposition::FabricRedirect,
        "the positioned Demote must rewrite the queued install (#9720 R2)"
    );
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "the drain must consume the debt exactly once (#9720)"
    );
}

/// #9720 R4 (parent GPT-2 failback): demote debt stranded past a failback must
/// NOT flip newly established local sessions. Recorded directly against an
/// ACTIVE RG (the post-failback state), then applied over a fresh local flow.
///
/// RED on v2 (no filter): flips the new session. GREEN when dispatch filters
/// debt against current RG state — and the skip is counted (parent O8).
#[test]
fn stranded_demote_debt_skipped_after_failback_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 108;
    crate::afxdp::worker_queue::clear_transition_debt(W);

    let mut sessions = SessionTable::new();
    let key = test_key();
    let now_ns = monotonic_nanos();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        test_decision(),
        test_metadata(),
        SessionOrigin::ForwardFlow,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    // Stranded T1 demote debt, applied after the T2 failback (RG active).
    let skipped_before =
        crate::afxdp::worker_queue::HA_TRANSITION_DEMOTE_STALE_SKIPPED.load(Ordering::Relaxed);
    crate::afxdp::worker_queue::record_transition_debt(W, &[1], &[], false, 0);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let ha_state = BTreeMap::from([(1, active_ha_runtime(now_ns / 1_000_000_000))]);
    let results = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &test_forwarding_state_with_fabric(),
        &ha_state,
        &Arc::new(ShardedNeighborMap::new()),
        W,
        &mut VecDeque::new(),
    );

    assert!(
        results.cancelled_keys.is_empty(),
        "stale demote debt must not cancel post-failback sessions (#9720 R4)"
    );
    let (_, origin) = sessions
        .lookup_with_origin(&key, now_ns, 0x10)
        .expect("local session");
    assert!(
        !origin.is_peer_synced(),
        "stale demote debt must not flip post-failback origins (#9720 R4)"
    );
    assert!(
        crate::afxdp::worker_queue::HA_TRANSITION_DEMOTE_STALE_SKIPPED.load(Ordering::Relaxed)
            > skipped_before,
        "the filtered demote RG must be counted as stale-skipped (#9720 R4)"
    );
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "one apply must consume the debt exactly once (#9720)"
    );
}

/// #9720 R3b: the queue-empty clause. A debt op recorded with an overstated
/// countdown (the producer reads the length under the queue guard but records
/// after releasing it; a drain or deschedule in between overstates it) must
/// still dispatch once the queue is fully drained — an empty queue means
/// every pre-transition command was dispatched regardless.
///
/// Recorded here with a full-backlog countdown against an EMPTY queue (the
/// extreme overstatement): one apply dispatches it. Without the clause this
/// debt would strand forever — nothing left to drain down the countdown.
#[test]
fn overstated_countdown_dispatched_on_empty_queue_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 111;
    crate::afxdp::worker_queue::clear_transition_debt(W);

    let mut sessions = SessionTable::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    crate::afxdp::worker_queue::record_transition_debt(
        W,
        &[],
        &[],
        true,
        crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS,
    );

    let now_ns = monotonic_nanos();
    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_ns / 1_000_000_000))]);
    let results = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &test_forwarding_state_with_fabric(),
        &ha_state,
        &Arc::new(ShardedNeighborMap::new()),
        W,
        &mut VecDeque::new(),
    );

    assert!(
        results.vacate_all_shared_exact_slots,
        "an overstated countdown must not strand debt on an empty queue (#9720 R3b)"
    );
    assert!(
        !results.transition_debt_pending,
        "nothing may remain pending after the clause fires"
    );
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "one apply must consume the debt exactly once (#9720)"
    );
}

/// #9720 R5a (parent O7 behavioral twin): cross-RG split debt. A refused
/// Refresh[1,2] followed by a refused Demote[1] must supersede RG1's refresh
/// (record-time strip) and dispatch RG2's refresh plus RG1's demote: RG1's
/// session demoted + cancelled, RG2's stale reverse healed.
#[test]
fn split_debt_supersedes_and_dispatches_per_rg_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 109;
    crate::afxdp::worker_queue::clear_transition_debt(W);

    let mut sessions = SessionTable::new();
    let now_ns = monotonic_nanos();
    // RG1 forward local session (fabric_ingress=false so the demote rewrite
    // lands FabricRedirect — see R2's fixture note).
    let key1 = test_key();
    assert!(sessions.install_with_protocol_with_origin(
        key1.clone(),
        test_decision(),
        SessionMetadata {
            fabric_ingress: false,
            ..test_metadata()
        },
        SessionOrigin::ForwardFlow,
        now_ns,
        PROTO_TCP,
        0x10,
    ));
    // RG2 stale reverse (mirrors R1's entry, installed directly).
    let forward_key = test_key();
    let reverse_key = reverse_session_key(&forward_key, test_decision().nat);
    assert!(sessions.install_with_protocol_with_origin(
        reverse_key.clone(),
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::FabricRedirect,
                local_ifindex: 0,
                egress_ifindex: 21,
                tx_ifindex: 21,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2))),
                neighbor_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
                src_mac: Some([0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]),
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: test_decision().nat.reverse(
                forward_key.src_ip,
                forward_key.dst_ip,
                forward_key.src_port,
                forward_key.dst_port,
            ),
            install_table_domain: 0,
            install_table_check: 0,
        },
        SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false,
            ingress_zone: 2,
            egress_zone: 1,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 2,
            fabric_ingress: false,
            is_reverse: true,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        SessionOrigin::SyncImport,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    // T1 Refresh[1,2] refused, then T2 Demote[1] refused: RG1's refresh is
    // superseded at record time, leaving Refresh[2] + Demote[1].
    crate::afxdp::worker_queue::record_transition_debt(W, &[], &[1, 2], false, 0);
    crate::afxdp::worker_queue::record_transition_debt(W, &[1], &[], false, 0);
    assert_eq!(
        debt_shape_9720(W)
            .iter()
            .map(|(kind, rgs, _)| (*kind, rgs.clone()))
            .collect::<Vec<_>>(),
        vec![
            (
                crate::afxdp::worker_queue::TransitionDebtKind::Refresh,
                vec![2],
            ),
            (
                crate::afxdp::worker_queue::TransitionDebtKind::Demote,
                vec![1],
            ),
        ],
        "recording Demote[1] must strip RG1 from the older Refresh (#9720 R5a)"
    );

    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let ha_state = BTreeMap::from([
        (1, inactive_ha_runtime(now_ns / 1_000_000_000)),
        (2, active_ha_runtime(now_ns / 1_000_000_000)),
    ]);
    let results = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &test_forwarding_state_split_rgs(),
        &ha_state,
        &Arc::new(ShardedNeighborMap::new()),
        W,
        &mut VecDeque::new(),
    );

    assert_eq!(
        results.cancelled_keys,
        vec![key1.clone()],
        "RG1's demote must cancel its session (#9720 R5a)"
    );
    let (lookup1, origin1) = sessions
        .lookup_with_origin(&key1, now_ns, 0x10)
        .expect("demoted RG1 session");
    assert!(origin1.is_peer_synced());
    // Fixture policy: under split_rgs this demoted flow re-resolves to
    // NoRoute (no fabric path for it here) rather than R2's FabricRedirect —
    // the rewrite landing at all is what proves the demote ran; R2 pins the
    // FabricRedirect rewrite on the fabric fixture.
    assert_eq!(
        lookup1.decision.resolution.disposition,
        ForwardingDisposition::NoRoute,
        "RG1's demote must rewrite its session (#9720 R5a)"
    );
    let (lookup2, _) = sessions
        .lookup_with_origin(&reverse_key, now_ns, 0x10)
        .expect("refreshed RG2 reverse");
    assert_eq!(
        lookup2.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "RG2's refresh must heal its reverse (#9720 R5a)"
    );
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "one apply must consume the debt exactly once (#9720)"
    );
}

/// #9720 R5b (parent O7 behavioral twin): same-RG triple flap. Demote[1],
/// Refresh[1], Demote[1] refused in order collapse by supersession to a
/// single Demote[1]; net effect is exactly one demotion — no failback
/// corruption, no duplicate cancels.
#[test]
fn triple_flap_debt_collapses_to_net_demote_9720() {
    // #9720 review B4: surveyed-free worker id (see demote cell).
    const W: u32 = 110;
    crate::afxdp::worker_queue::clear_transition_debt(W);

    let mut sessions = SessionTable::new();
    let key = test_key();
    let now_ns = monotonic_nanos();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        test_decision(),
        test_metadata(),
        SessionOrigin::ForwardFlow,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    crate::afxdp::worker_queue::record_transition_debt(W, &[1], &[], false, 0);
    crate::afxdp::worker_queue::record_transition_debt(W, &[], &[1], false, 0);
    crate::afxdp::worker_queue::record_transition_debt(W, &[1], &[], false, 0);
    assert_eq!(
        debt_shape_9720(W)
            .iter()
            .map(|(kind, rgs, _)| (*kind, rgs.clone()))
            .collect::<Vec<_>>(),
        vec![(
            crate::afxdp::worker_queue::TransitionDebtKind::Demote,
            vec![1],
        )],
        "the flap must collapse to a single net Demote[1] (#9720 R5b)"
    );

    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let ha_state = BTreeMap::from([(1, inactive_ha_runtime(now_ns / 1_000_000_000))]);
    let results = apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &test_forwarding_state_with_fabric(),
        &ha_state,
        &Arc::new(ShardedNeighborMap::new()),
        W,
        &mut VecDeque::new(),
    );

    assert_eq!(
        results.cancelled_keys,
        vec![key.clone()],
        "the collapsed demote must cancel exactly once (#9720 R5b)"
    );
    let (_, origin) = sessions
        .lookup_with_origin(&key, now_ns, 0x10)
        .expect("demoted session");
    assert!(
        origin.is_peer_synced(),
        "the collapsed demote must flip the origin (#9720 R5b)"
    );
    assert!(
        crate::afxdp::worker_queue::transition_debt_for_test(W).is_empty(),
        "one apply must consume the debt exactly once (#9720)"
    );
}

// --- #9960: one declined decision governs the whole synced delete. ---
//
// The under-lock predicate already protects the shared forward and reverse rows
// (#9714 r2 F3). The defect was that the other teardown legs ran before, after
// or regardless of that decision. Each required leg below has its own cell so a
// single-gate mutant has one directly targetable failure.

/// Build one deterministic under-lock decline. The initial snapshot is a peer
/// entry, so #9714's early ownership refusal cannot fire. At the test-only seam
/// after that snapshot, a publisher thread installs a LOCAL replacement under
/// the same key and rendezvouses before the delete reaches its conditional
/// removal. The predicate therefore sees the replacement, declines it, and
/// cannot be reached by scheduler luck.
fn declined_delete_fixture_9960() -> (
    Fixture9714,
    SessionKey,
    SessionKey,
    super::session_import::SyncedDeleteOutcome,
    Vec<crate::afxdp::bpf_map::SessionMapWriteRecord>,
    u64,
) {
    use std::sync::{Arc, Barrier};

    let fixture = fixture_9714_with_origin(true, SessionOrigin::SyncImport);
    let key = fixture.forward.key.clone();
    let reverse_key = fixture.reverse_key.clone();
    let mut replacement = fixture.forward.clone();
    replacement.origin = SessionOrigin::ForwardFlow;
    assert!(
        !replacement.origin.is_peer_synced(),
        "FIXTURE: the replacement must be LOCAL-origin"
    );
    assert!(
        fixture.shared_has(&key) && fixture.shared_has(&reverse_key),
        "FIXTURE: the peer forward and reverse must be seeded"
    );
    file_prewarm_9714(&fixture, &key);
    assert!(
        prewarm_filed_9714(&fixture, &key),
        "FIXTURE: the key must be filed before the decline"
    );
    let refused_before = PEER_DELETE_REFUSED_LOCAL_OWNED.load(Ordering::Relaxed);
    crate::afxdp::bpf_map::clear_session_map_writes();

    let domain = fixture.coordinator.session_domain().clone();
    let publisher_ready = Arc::new(Barrier::new(2));
    let published = Arc::new(Barrier::new(2));
    domain.set_synced_delete_after_clone_hook_for_test({
        let publisher_ready = Arc::clone(&publisher_ready);
        let published = Arc::clone(&published);
        move |_domain, _key| {
            // The publisher cannot proceed until the delete has cloned the
            // original peer entry and reached this exact seam.
            publisher_ready.wait();
            // Do not let the delete acquire the removal lock until the
            // replacement's complete shared publish has finished.
            published.wait();
        }
    });

    let outcome = std::thread::scope(|scope| {
        let publisher_domain = domain.clone();
        let publisher_ready = Arc::clone(&publisher_ready);
        let published = Arc::clone(&published);
        let publisher = scope.spawn(move || {
            publisher_ready.wait();
            crate::afxdp::shared_ops::publish_shared_session(
                &publisher_domain.sessions.synced,
                &publisher_domain.sessions.nat,
                &publisher_domain.sessions.forward_wire,
                &publisher_domain.sessions.owner_rg_indexes,
                &replacement,
            );
            published.wait();
        });
        let outcome = domain.delete_synced(key.clone(), SyncedDeleteMode::PEER, false);
        publisher.join().expect("decline publisher");
        outcome
    });
    let writes = crate::afxdp::bpf_map::session_map_writes();
    (fixture, key, reverse_key, outcome, writes, refused_before)
}

/// Matrix row 1/6: a declined delete keeps the kernel steering row.
#[test]
fn declined_synced_delete_keeps_steering_row_9960() {
    let (fixture, _key, _reverse_key, _outcome, writes, _refused_before) =
        declined_delete_fixture_9960();
    assert!(
        !writes
            .iter()
            .any(|write| write.value.is_none() && write.key == fixture.forward.key),
        "DECLINED delete removed the live replacement's steering row; writes: {writes:?}"
    );
}

/// Matrix row 2/5: the shared forward authority survives. This row is already
/// green on origin/master; its single-gate mutant is RED in the fail-on-revert
/// matrix because removing the existing `SharedRemoval::Declined` gate changes
/// the observed shared state.
#[test]
fn declined_synced_delete_keeps_shared_forward_9960() {
    let (fixture, key, _reverse_key, _outcome, _writes, _refused_before) =
        declined_delete_fixture_9960();
    assert!(
        fixture.shared_has(&key),
        "DECLINED delete removed the live replacement's shared forward authority"
    );
    let origin = fixture
        .coordinator
        .sessions
        .synced
        .lock()
        .expect("synced map")
        .get(&key)
        .map(|entry| entry.origin);
    assert_eq!(
        origin,
        Some(SessionOrigin::ForwardFlow),
        "DECLINED delete did not leave the LOCAL replacement in shared authority"
    );
}

/// Matrix row 3/5: a declined delete keeps the reverse companion.
#[test]
fn declined_synced_delete_keeps_reverse_companion_9960() {
    let (fixture, _key, reverse_key, _outcome, _writes, _refused_before) =
        declined_delete_fixture_9960();
    assert!(
        fixture.shared_has(&reverse_key),
        "DECLINED delete removed the live session's reverse companion"
    );
}

/// Matrix row 4/5: a declined delete does not fan out DeleteSynced.
#[test]
fn declined_synced_delete_skips_worker_fanout_9960() {
    let (fixture, key, reverse_key, _outcome, _writes, _refused_before) =
        declined_delete_fixture_9960();
    assert!(
        !fixture.queued_delete(&key) && !fixture.queued_delete(&reverse_key),
        "DECLINED delete fanned DeleteSynced to a sibling worker"
    );
}

/// Matrix row 5/5: a declined delete is distinguishable from Applied, so the
/// Go caller does not delete its BPF mirror row.
#[test]
fn declined_synced_delete_reports_refusal_9960() {
    use super::session_import::SyncedDeleteOutcome;

    let (_fixture, _key, _reverse_key, outcome, _writes, _refused_before) =
        declined_delete_fixture_9960();
    assert_eq!(
        outcome,
        SyncedDeleteOutcome::RefusedConcurrentLocalOwned,
        "DECLINED delete returned the wrong outcome; the Go side would delete the kept mirror row"
    );
    assert!(
        outcome.keeps_caller_rows(),
        "DECLINED delete outcome did not preserve caller-owned mirror rows"
    );
}

/// Additional #9960 row: a declined delete leaves the reverse-prewarm filing
/// for the live replacement. Removing this leg is a distinct single-gate
/// mutant even though it is maintained by the shared-removal helper as well.
#[test]
fn declined_synced_delete_keeps_reverse_prewarm_filing_9960() {
    let (fixture, key, _reverse_key, _outcome, _writes, _refused_before) =
        declined_delete_fixture_9960();
    assert!(
        prewarm_filed_9714(&fixture, &key),
        "DECLINED delete un-filed a live replacement from reverse prewarm"
    );
}

/// Additional #9960 row: the concurrent ownership decline is visible on the
/// same counter as the #9714 early ownership refusal.
#[test]
fn declined_synced_delete_counts_concurrent_ownership_refusal_9960() {
    let (_fixture, _key, _reverse_key, _outcome, _writes, refused_before) =
        declined_delete_fixture_9960();
    assert_eq!(
        PEER_DELETE_REFUSED_LOCAL_OWNED.load(Ordering::Relaxed),
        refused_before + 1,
        "DECLINED delete did not increment the peer-local-owned refusal counter"
    );
}

/// Applied control: a peer delete with no replacement still removes all
/// teardown state and reports Applied. Existing #9714 acceptance/control cells
/// pin the same behavior; this cell pins the new outcome discriminant too.
#[test]
fn an_unraced_peer_delete_still_reports_applied_9960() {
    use super::session_import::SyncedDeleteOutcome;

    let fixture = fixture_9714_with_origin(true, SessionOrigin::SyncImport);
    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, false);
    assert!(
        matches!(outcome, SyncedDeleteOutcome::Applied),
        "an applied peer delete must retain the Applied outcome"
    );
}

/// #9714 pin: the early ownership refusal remains its original distinct
/// outcome, rather than being relabelled as the concurrent decline.
#[test]
fn early_ownership_refusal_keeps_its_original_outcome_9960() {
    use super::session_import::SyncedDeleteOutcome;

    let fixture = fixture_9714(true);
    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, false);
    assert!(
        matches!(outcome, SyncedDeleteOutcome::RefusedLocalOwned),
        "the #9714 early ownership refusal changed outcome"
    );
}

/// #9714 F3c expiry condition: without a replacement, a single-threaded
/// delete cannot reach the concurrent-decline state. The actual decline is
/// driven by the deterministic concurrent harness above.
#[test]
fn single_threaded_peer_delete_never_spuriously_declines_9960() {
    use super::session_import::SyncedDeleteOutcome;

    for _ in 0..20 {
        let fixture = fixture_9714_with_origin(true, SessionOrigin::SyncImport);
        let outcome = fixture
            .coordinator
            .session_domain()
            .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::PEER, false);
        assert!(matches!(outcome, SyncedDeleteOutcome::Applied));
    }
}

// #10512 lease pin (preflight-deletion ruling): the micro-batch leases ALL of
// its keys — every forward plus every captured companion — together before
// ANY SessionTable mutation. Pre-holding any one of them must refuse the
// batch with shared authority fully intact (lease-before-mutation); holding
// an unrelated tuple must not disturb it (exact coverage, no over-fencing).
// Zero workers throughout: fan-outs go vacuous and the shared-only batch
// exercises lease + shared remove + probe + repair deterministically. Mirror
// writes fail closed in unit tests (no BPF fds), so post-lease progress
// asserts shared removal plus the mirror-failed verdict — never success.
struct Fixture10512Lease {
    coordinator: Coordinator,
    forward: SyncedSessionEntry,
    reverse: SyncedSessionEntry,
}

fn fixture_10512_lease(
    octet: u8,
    src_port: u16,
    dst_port: u16,
    forward_id: u64,
    companion_id: u64,
) -> Fixture10512Lease {
    // Distinct TEST-NET tuples per cell: the tuple gate is process-global and
    // tests run in parallel, so lease coverage cells must not share tuples
    // with each other (or with other suites' gate users).
    let coordinator = Coordinator::new();
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let mut forward = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
    decision: SessionDecision {
        resolution: test_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    },
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: forward_id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    forward.metadata.is_reverse = false;
    let reverse_key = reverse_session_key(&key, NatDecision::default());
    let mut reverse = forward.clone();
    reverse.key = reverse_key;
    reverse.origin = SessionOrigin::ReverseFlow;
    reverse.metadata.is_reverse = true;
    reverse.session_id = companion_id;
    for entry in [&forward, &reverse] {
        crate::afxdp::shared_ops::publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            entry,
        );
    }
    Fixture10512Lease {
        coordinator,
        forward,
        reverse,
    }
}

impl Fixture10512Lease {
    fn shared_has(&self, key: &SessionKey) -> bool {
        self.coordinator
            .sessions
            .synced
            .lock()
            .expect("synced map")
            .contains_key(key)
    }

    fn capture(&self) -> Vec<crate::protocol::SessionPolicyMatch> {
        vec![crate::protocol::SessionPolicyMatch {
            addr_family: 4,
            routing_domain: 0,
            tuple: crate::afxdp::ha::policy_tuple_from_key(&self.forward.key)
                .expect("forward tuple encodes"),
            reverse_key: Some(
                crate::afxdp::ha::policy_tuple_from_key(&self.reverse.key)
                    .expect("reverse tuple encodes"),
            ),
            policy_id: 7,
            created_secs: 0,
            created_ns: 0,
            expected_rt_flow_session_id: self.forward.session_id,
            expected_companion_rt_flow_session_id: self.reverse.session_id,
            // #10626: delete-path test — zones/rematch inputs irrelevant here.
            ingress_zone_id: 0,
            egress_zone_id: 0,
            dnat: false,
            nat_dst_ip: String::new(),
            nat_dst_port: 0,
        }]
    }
}
// #10626: the helper READ must carry the rename-rematch inputs — live zones
// plus DNAT-ness — so the Go capture can rematch a renamed session.
#[test]
fn policy_match_carries_rename_rematch_inputs_10626() {
    let key = test_key();
    let metadata = SessionMetadata { forward_wire_alias_origin: false, ingress_zone: 7,
        egress_zone: 9,
    nat_scope_ifindex: None,
    ..test_metadata() };
    let nat = NatDecision {
        rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))),
        rewrite_dst_port: Some(8443),
        ..NatDecision::default()
    };
    let matched =
        crate::afxdp::ha::policy_match_from_parts(&key, &metadata, nat, 0xA11CE, 1_500_000_000)
            .expect("v4 tuple encodes");
    assert_eq!(
        (matched.ingress_zone_id, matched.egress_zone_id),
        (7, 9),
        "zones must come from the live metadata"
    );
    assert!(matched.dnat, "a translated dst is a DNAT row");
    assert_eq!(matched.nat_dst_ip, "10.0.61.102");
    assert_eq!(matched.nat_dst_port, 8443);

    let plain = crate::afxdp::ha::policy_match_from_parts(
        &key,
        &metadata,
        NatDecision::default(),
        0xB22CE,
        1_500_000_000,
    )
    .expect("v4 tuple encodes");
    assert!(
        !plain.dnat && plain.nat_dst_ip.is_empty() && plain.nat_dst_port == 0,
        "a non-NAT row must carry empty DNAT inputs"
    );
    assert_eq!(
        (plain.ingress_zone_id, plain.egress_zone_id),
        (7, 9),
        "zones are stamped even without NAT"
    );
}

#[test]
fn policy_batch_lease_covers_forward_key_10512() {
    let fixture = fixture_10512_lease(211, 41193, 51193, 0xF10512, 0xC10512);
    let domain = fixture.coordinator.session_domain();
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([fixture.forward.key.clone()])
        .expect("test lease on the forward tuple");
    let (outcomes, complete, errors) =
        domain.delete_policy_batch_matches(&fixture.capture(), false);
    assert!(
        !complete && outcomes.is_empty(),
        "a fenced forward key must fail the batch with no usable outcomes"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("policy-batch-lease-refused")),
        "failure must name the lease refusal, got {errors:?}"
    );
    assert!(
        fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse.key),
        "lease-before-mutation: a refused lease must leave shared authority intact"
    );
    drop(held);
    // Control: released, the same batch proceeds — shared rows removed, and
    // the only failure left is the mirror write wanting BPF fds unit tests
    // cannot create. That error proves post-lease progress, not a second
    // refusal.
    let (outcomes, complete, errors) =
        domain.delete_policy_batch_matches(&fixture.capture(), false);
    assert!(!complete && outcomes.is_empty());
    assert!(
        errors.iter().any(|e| e == "policy-batch-mirror-failed"),
        "released, the batch must reach the mirror stage, got {errors:?}"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
        "released, both shared rows must be conditionally removed"
    );
}

#[test]
fn policy_batch_lease_covers_companion_key_10512() {
    let fixture = fixture_10512_lease(212, 41293, 51293, 0xF20512, 0xC20512);
    let domain = fixture.coordinator.session_domain();
    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([fixture.reverse.key.clone()])
        .expect("test lease on the companion tuple");
    let (outcomes, complete, errors) =
        domain.delete_policy_batch_matches(&fixture.capture(), false);
    assert!(
        !complete && outcomes.is_empty(),
        "a fenced companion key must fail the batch with no usable outcomes"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("policy-batch-lease-refused")),
        "failure must name the lease refusal, got {errors:?}"
    );
    assert!(
        fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse.key),
        "lease-before-mutation: a refused lease must leave shared authority intact"
    );
    drop(held);
    let (outcomes, complete, errors) =
        domain.delete_policy_batch_matches(&fixture.capture(), false);
    assert!(!complete && outcomes.is_empty());
    assert!(
        errors.iter().any(|e| e == "policy-batch-mirror-failed"),
        "released, the batch must reach the mirror stage, got {errors:?}"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
        "released, both shared rows must be conditionally removed"
    );
}

#[test]
fn policy_batch_lease_ignores_unrelated_tuple_10512() {
    let fixture = fixture_10512_lease(213, 41393, 51393, 0xF30512, 0xC30512);
    let domain = fixture.coordinator.session_domain();
    let unrelated = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
        src_port: 41099,
        dst_port: 51099,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let _held = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([unrelated])
        .expect("test lease on an unrelated tuple");
    // A held UNRELATED tuple must not disturb the batch: it proceeds past
    // acquisition (shared rows removed) and stops only at the mirror write
    // unit tests cannot perform.
    let (outcomes, complete, errors) =
        domain.delete_policy_batch_matches(&fixture.capture(), false);
    assert!(!complete && outcomes.is_empty());
    assert!(
        errors.iter().any(|e| e == "policy-batch-mirror-failed"),
        "an unrelated hold must not refuse acquisition, got {errors:?}"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
        "an unrelated hold must not prevent the conditional removes"
    );
    // Hold observer: exactly one hold recorded for the leased batch, with a
    // sane average (sub-second bound — generous enough to never flake, tight
    // enough to catch seconds-scale wedging) and max >= average (invariant).
    let count = fixture.coordinator.policy_batch_count_total();
    let total_ns = fixture.coordinator.policy_batch_hold_ns_total();
    let max_ns = fixture.coordinator.policy_batch_hold_max_ns();
    assert_eq!(count, 1, "one leased batch must record exactly one hold");
    assert!(
        total_ns / count < 1_000_000_000,
        "average hold must read ms-typical, got {total_ns}ns over {count}"
    );
    assert!(
        max_ns >= total_ns / count,
        "max hold must bound the average"
    );
}

/// #10512: an absent expected companion is converged (Applied), not partial —
/// only a LIVE different incarnation preserves and reports. Shared half (the
/// worker half is pinned in session_glue tests). Covers the trichotomy
/// directly against `remove_shared_policy_item` (no lease, workers, or BPF):
/// absent → Applied + forward gone; same → Applied + both gone;
/// different-live → PartialCompanion + forward gone + companion kept.
#[test]
fn policy_shared_absent_companion_is_applied_not_partial_10512() {
    use super::session_import::SyncedDeleteOutcome;

    // (A) Companion absent: forward installed alone; expected companion id +
    // captured key given but no live row. Applied, forward gone.
    {
        let coordinator = Coordinator::new();
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 221)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 221)),
            src_port: 42193,
            dst_port: 52193,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let forward = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key: key.clone(),
        decision: SessionDecision {
            resolution: test_resolution(),
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: test_metadata(),
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 0,
        session_id: 0xF40512,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
        persistent_lease_hold: None,
            source_nat_static: None,
        };
        crate::afxdp::shared_ops::publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &forward,
        );
        let captured = reverse_session_key(&key, NatDecision::default());
        let outcome = coordinator.session_domain().remove_shared_policy_item(
            &key,
            0xF40512,
            0xC40512,
            Some(&captured),
            false,
        );
        assert!(
            matches!(outcome, SyncedDeleteOutcome::Applied),
            "absent companion is converged, not partial; got {outcome:?}"
        );
        assert!(
            !coordinator
                .sessions
                .synced
                .lock()
                .expect("synced map")
                .contains_key(&key),
            "forward row must be gone"
        );
    }
    // (B) Companion present with a different live incarnation: forward
    // removed, companion preserved, PartialCompanion.
    {
        let fixture = fixture_10512_lease(222, 42293, 52293, 0xF50512, 0xC50512);
        let captured = reverse_session_key(&fixture.forward.key, fixture.forward.decision.nat);
        let outcome = fixture
            .coordinator
            .session_domain()
            .remove_shared_policy_item(
                &fixture.forward.key,
                fixture.forward.session_id,
                0xDEADBEEF,
                Some(&captured),
                false,
            );
        assert!(
            matches!(outcome, SyncedDeleteOutcome::PartialCompanion),
            "a LIVE different companion incarnation must report partial; got {outcome:?}"
        );
        assert!(
            !fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse.key),
            "forward gone, live companion preserved"
        );
    }
    // (C) Companion present with the expected incarnation: both removed, Applied.
    {
        let fixture = fixture_10512_lease(223, 42393, 52393, 0xF60512, 0xC60512);
        let captured = reverse_session_key(&fixture.forward.key, fixture.forward.decision.nat);
        let outcome = fixture
            .coordinator
            .session_domain()
            .remove_shared_policy_item(
                &fixture.forward.key,
                fixture.forward.session_id,
                fixture.reverse.session_id,
                Some(&captured),
                false,
            );
        assert!(
            matches!(outcome, SyncedDeleteOutcome::Applied),
            "matched companion must remove cleanly; got {outcome:?}"
        );
        assert!(
            !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
            "both shared rows must be gone"
        );
    }
    // (D) Self-reversing tuple (forward and companion are the SAME key):
    // removed once, Applied (not PartialCompanion) — the companion
    // removal is subsumed by the forward removal, not a second removal
    // that finds Absent.
    {
        let coordinator = Coordinator::new();
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 224)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 224)),
            src_port: 42493,
            dst_port: 42493,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        assert_eq!(
            reverse_session_key(&key, NatDecision::default()),
            key,
            "fixture must be self-reversing"
        );
        let mut metadata = test_metadata();
        metadata.is_reverse = false;
        let forward = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key: key.clone(),
        decision: SessionDecision {
            resolution: test_resolution(),
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 0,
        session_id: 0xF70512,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
        persistent_lease_hold: None,
            source_nat_static: None,
        };
        crate::afxdp::shared_ops::publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &forward,
        );
        let outcome = coordinator.session_domain().remove_shared_policy_item(
            &key,
            0xF70512,
            0xF70512,
            Some(&key),
            false,
        );
        assert!(
            matches!(outcome, SyncedDeleteOutcome::Applied),
            "self-reversing removal must be Applied, not partial; got {outcome:?}"
        );
        assert!(
            !coordinator
                .sessions
                .synced
                .lock()
                .expect("synced map")
                .contains_key(&key),
            "self-reversing row must be gone"
        );
    }
}

/// #10512 abort-ordering pin (bounded-abort ruling): when the remove fan-out
/// cannot queue (worker command queue pre-filled to cap here — deterministic,
/// no sleeps), the abort cancels fences, COMPLETES the shared half (quiesce —
/// infallible, still fenced), attempts fenced repair, then fails loud.
/// Asserts quiesce-happened (shared rows gone) plus the loud error with no
/// usable outcomes — never silent, never half-fenced. The probe attempt also
/// meets the full queue and is skipped the same deterministic way (no waits).
#[test]
fn policy_batch_remove_abort_quiesces_shared_then_fails_loud_10512() {
    let mut fixture = fixture_10512_lease(225, 42593, 52593, 0xF80512, 0xC80512);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    {
        let mut queue = commands.lock().expect("queue");
        for _ in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
            queue.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands)),
        None,
    );
    let (outcomes, complete, errors) = fixture
        .coordinator
        .session_domain()
        .delete_policy_batch_matches(&fixture.capture(), false);
    assert!(
        !complete && outcomes.is_empty(),
        "an aborted batch must carry no usable outcomes"
    );
    assert!(
        errors.iter().any(|e| e == "policy-batch-remove-aborted"),
        "abort must name itself loudly, got {errors:?}"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
        "quiesce: the deterministic shared half must land even on abort"
    );
}

/// #10512 abort-ordering pin (bounded-abort ruling), dead-worker half: a
/// worker already dead at fan-out fails the remove (a panic during commit
/// fails loud — revocation must not silently succeed alongside one), and the
/// abort still quiesces shared before failing. Dead tables died with their
/// threads (no Arc<SessionTable> exists), so no worker evidence is missing —
/// but the batch fails regardless, by policy, not by uncertainty.
#[test]
fn policy_batch_dead_abort_quiesces_shared_then_fails_loud_10512() {
    let mut fixture = fixture_10512_lease(226, 42693, 52693, 0xF90512, 0xC90512);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands);
    handle
        .runtime_atomics
        .dead
        .store(true, std::sync::atomic::Ordering::SeqCst);
    fixture
        .coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);
    let (outcomes, complete, errors) = fixture
        .coordinator
        .session_domain()
        .delete_policy_batch_matches(&fixture.capture(), false);
    assert!(
        !complete && outcomes.is_empty(),
        "a pre-dead worker must fail the batch with no usable outcomes"
    );
    assert!(
        errors.iter().any(|e| e == "policy-batch-remove-aborted"),
        "abort must name itself loudly, got {errors:?}"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
        "quiesce: the deterministic shared half must land even on abort"
    );
}

/// #10512: the abort-path probe retries once — a first probe that never acks
/// (scripted stall: command dropped) is followed by a second that succeeds —
/// and the batch still fails loud (revocation was already incomplete; the
/// retry only maximizes repair coverage). Deterministic: drops guarantee
/// both 250ms timeouts with no timing races (nothing ever acks a dropped
/// command), and the scripted ack lands in ~milliseconds against a 250ms
/// budget. A mock worker thread drains the queue per the script below.
#[test]
fn policy_batch_abort_probe_retries_once_then_fails_loud_10512() {
    let mut fixture = fixture_10512_lease(227, 42793, 52793, 0xFA0512, 0xCA0512);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    // Script: drop the remove (forces abort via timeout) and the first probe
    // (forces the retry), ack everything after. Counters prove exact shape.
    let removes_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let probes_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker = {
        let commands = Arc::clone(&commands);
        let removes_seen = Arc::clone(&removes_seen);
        let probes_seen = Arc::clone(&probes_seen);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut probes_acked = 0usize;
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                let drained: Vec<WorkerCommand> =
                    { commands.lock().expect("commands").drain(..).collect() };
                for cmd in drained {
                    match cmd {
                        WorkerCommand::DeletePolicyBatch { .. } => {
                            removes_seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            // Drop: never ack (forces the remove timeout).
                        }
                        WorkerCommand::ProbePolicyBatch { pending, .. } => {
                            let n = probes_seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            // Drop the first probe, ack the retry.
                            if n > 0 {
                                probes_acked += 1;
                                pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                            }
                        }
                        _ => {}
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            probes_acked
        })
    };
    let (outcomes, complete, errors) = fixture
        .coordinator
        .session_domain()
        .delete_policy_batch_matches(&fixture.capture(), false);
    stop.store(true, std::sync::atomic::Ordering::Release);
    let probes_acked = worker.join().expect("mock worker");
    assert!(
        !complete && outcomes.is_empty(),
        "an aborted batch must carry no usable outcomes"
    );
    assert!(
        errors.iter().any(|e| e == "policy-batch-remove-aborted"),
        "abort must name itself loudly, got {errors:?}"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
        "quiesce: the deterministic shared half must land even on abort"
    );
    assert_eq!(
        removes_seen.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the remove envelope must arrive exactly once (no remove retry)"
    );
    assert_eq!(
        probes_seen.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the abort probe must retry exactly once after the first stalls"
    );
    assert_eq!(probes_acked, 1, "exactly the retried probe must be acked");
}

/// #10512 advisory-25/2: coordinator-owned phase 2 executes each intent
/// under ITS collecting worker's holder bit, against a caller-held
/// Finalizing lease. Covered intent: BPF deletes recorded, worker claim
/// retired, returns true. Uncovered intent: fails loud BEFORE any write
/// (registry untouched), returns false. The retirement assert is the
/// holder pin — execute under `Coordinator` and the worker's claim bit
/// survives (`remove_claim` returns Remaining without running delete).
#[test]
fn policy_deferred_redirects_execute_under_collecting_worker_holder_10512() {
    let fixture = fixture_10512_lease(230, 42093, 52093, 0xF80512, 0xC80512);
    let key = fixture.forward.key.clone();
    // Production-fidelity lease: acquired + Finalizing, exactly as the batch holds it.
    let lease = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([key.clone()])
        .expect("test lease on the forward tuple");
    lease.begin_finalizing().expect("test lease finalizes");
    // Pre-claim the session row for Worker(1): the collector's holder.
    let owners = crate::afxdp::bpf_map::SteeringRowOwners::default();
    let row = crate::afxdp::bpf_map::session_map_row(&key);
    owners
        .publish_row_for_test(
            &row,
            &key,
            crate::afxdp::bpf_map::SteeringHolder::Worker(1),
            || Ok(()),
        )
        .expect("pre-claim publishes");
    assert_eq!(
        owners.held_row_count(&key, 1),
        1,
        "fixture must pre-claim one row"
    );
    // Base holder is Coordinator: the helper must override per-intent.
    let map = crate::afxdp::bpf_map::SteeringMap {
        fd: crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD,
        owners: &owners,
        holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
    };
    let intent = crate::afxdp::DeferredRedirectDelete {
        key: key.clone(),
        decision: fixture.forward.decision.clone(),
        metadata: fixture.forward.metadata.clone(),
        origin: fixture.forward.origin,
        worker_id: 1,
    };
    crate::afxdp::bpf_map::clear_session_map_writes();
    let ok = crate::afxdp::SessionDomain::execute_deferred_redirects(map, &lease, &[intent]);
    assert!(ok, "covered intent must execute cleanly");
    assert!(
        crate::afxdp::bpf_map::session_map_writes()
            .iter()
            .any(|record| record.value.is_none() && record.key == key),
        "covered intent must record BPF deletes for its key"
    );
    assert_eq!(
        owners.held_row_count(&key, 1),
        0,
        "execution must retire the collecting worker's claim (holder pin)"
    );
    assert_eq!(
        owners.owner_count(&row),
        0,
        "the claimed row must be fully released"
    );
    // Uncovered intent: loud failure BEFORE any write — registry untouched.
    let mut outside_key = key.clone();
    outside_key.src_port = outside_key.src_port.wrapping_add(1);
    let outside_row = crate::afxdp::bpf_map::session_map_row(&outside_key);
    owners
        .publish_row_for_test(
            &outside_row,
            &outside_key,
            crate::afxdp::bpf_map::SteeringHolder::Worker(1),
            || Ok(()),
        )
        .expect("pre-claim publishes");
    let outside = crate::afxdp::DeferredRedirectDelete {
        key: outside_key.clone(),
        decision: fixture.forward.decision.clone(),
        metadata: fixture.forward.metadata.clone(),
        origin: fixture.forward.origin,
        worker_id: 1,
    };
    crate::afxdp::bpf_map::clear_session_map_writes();
    let ok = crate::afxdp::SessionDomain::execute_deferred_redirects(map, &lease, &[outside]);
    assert!(!ok, "uncovered intent must fail loud");
    assert!(
        crate::afxdp::bpf_map::session_map_writes().is_empty(),
        "cover failure must precede any BPF write"
    );
    assert_eq!(
        owners.held_row_count(&outside_key, 1),
        1,
        "failed intent must leave the registry untouched"
    );
}

/// #10512 advisory-25/2: end-to-end wiring — a mock worker that stashes a
/// covered intent and acks drives the coordinator through execution: BPF
/// deletes for the intent key are RECORDED (execution ran), and the batch
/// continues past execution to the mirror verdict (repair fails closed on
/// absent conntrack fds — never success in unit tests). Delete the
/// coordinator's execute call and the recorder stays empty.
#[test]
fn policy_batch_covered_intent_executes_then_reports_mirror_10512() {
    let mut fixture = fixture_10512_lease(228, 42893, 52893, 0xFC0512, 0xCC0512);
    fixture
        .coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    // Mock worker: stash ONE covered intent (built from the leased item key,
    // so coverage is structural, not hardcoded), mark applied, ack; ack
    // probes immediately (absence — repair then fails closed on fd -1).
    let decision = fixture.forward.decision.clone();
    let metadata = fixture.forward.metadata.clone();
    let origin = fixture.forward.origin;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker = {
        let commands = Arc::clone(&commands);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                let drained: Vec<WorkerCommand> =
                    { commands.lock().expect("commands").drain(..).collect() };
                for cmd in drained {
                    match cmd {
                        WorkerCommand::DeletePolicyBatch {
                            items,
                            intents,
                            applied,
                            pending,
                            ..
                        } => {
                            intents.lock().expect("intents").push(
                                crate::afxdp::DeferredRedirectDelete {
                                    key: items[0].key.clone(),
                                    decision: decision.clone(),
                                    metadata: metadata.clone(),
                                    origin,
                                    worker_id: 0,
                                },
                            );
                            applied.lock().expect("applied")[0] = true;
                            pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                        }
                        WorkerCommand::ProbePolicyBatch { pending, .. } => {
                            pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                        }
                        _ => {}
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        })
    };
    crate::afxdp::bpf_map::clear_session_map_writes();
    let (outcomes, complete, errors) = fixture
        .coordinator
        .session_domain()
        .delete_policy_batch_matches(&fixture.capture(), false);
    stop.store(true, std::sync::atomic::Ordering::Release);
    worker.join().expect("mock worker");
    assert!(
        !complete && outcomes.is_empty(),
        "no conntrack fds: repair fails closed, got complete={complete} outcomes={outcomes:?}"
    );
    assert!(
        errors.iter().any(|e| e == "policy-batch-mirror-failed"),
        "covered intent must execute cleanly and continue to the mirror verdict, got {errors:?}"
    );
    assert!(
        crate::afxdp::bpf_map::session_map_writes()
            .iter()
            .any(|record| record.value.is_none() && record.key == fixture.forward.key),
        "coordinator must execute the stashed intent (BPF deletes recorded)"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
        "normal path must run the shared loop past execution"
    );
}

/// #10512 advisory-25/3: an uncovered intent fails the execution with the
/// phase-2 verdict — routed THROUGH the abort-convergence sequence (shared
/// quiesce + best-effort repair), never a direct return. Recorder stays
/// empty (cover failed before any write); shared converges (no zombie
/// authority behind the failed batch); the abort probe ran exactly once.
#[test]
fn policy_batch_uncovered_intent_fails_loud_then_quiesces_shared_10512() {
    let mut fixture = fixture_10512_lease(229, 42993, 52993, 0xFD0512, 0xCD0512);
    fixture
        .coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    // Mock worker: stash ONE intent for a key OUTSIDE the batch lease,
    // mark applied (the worker did remove), ack; ack probes immediately.
    let decision = fixture.forward.decision.clone();
    let metadata = fixture.forward.metadata.clone();
    let origin = fixture.forward.origin;
    let probes_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker = {
        let commands = Arc::clone(&commands);
        let probes_seen = Arc::clone(&probes_seen);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                let drained: Vec<WorkerCommand> =
                    { commands.lock().expect("commands").drain(..).collect() };
                for cmd in drained {
                    match cmd {
                        WorkerCommand::DeletePolicyBatch {
                            items,
                            intents,
                            applied,
                            pending,
                            ..
                        } => {
                            let mut outside = items[0].key.clone();
                            outside.src_port = outside.src_port.wrapping_add(1);
                            intents.lock().expect("intents").push(
                                crate::afxdp::DeferredRedirectDelete {
                                    key: outside,
                                    decision: decision.clone(),
                                    metadata: metadata.clone(),
                                    origin,
                                    worker_id: 0,
                                },
                            );
                            applied.lock().expect("applied")[0] = true;
                            pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                        }
                        WorkerCommand::ProbePolicyBatch { pending, .. } => {
                            probes_seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                        }
                        _ => {}
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        })
    };
    crate::afxdp::bpf_map::clear_session_map_writes();
    let (outcomes, complete, errors) = fixture
        .coordinator
        .session_domain()
        .delete_policy_batch_matches(&fixture.capture(), false);
    stop.store(true, std::sync::atomic::Ordering::Release);
    worker.join().expect("mock worker");
    assert!(
        !complete && outcomes.is_empty(),
        "an uncovered intent must fail the batch with no usable outcomes"
    );
    assert!(
        errors.iter().any(|e| e == "policy-batch-deferred-failed"),
        "execution failure must carry the phase-2 verdict, got {errors:?}"
    );
    // #14840: the shared quiesce below now releases the coordinator's
    // steering claim itself, so BPF deletes for the BATCH's own tuples
    // are expected. The cover-failure property is narrower: no write
    // may name the UNCOVERED intent key (forward src_port + 1).
    assert!(
        crate::afxdp::bpf_map::session_map_writes()
            .iter()
            .all(|record| record.key.src_port != fixture.forward.key.src_port.wrapping_add(1)),
        "cover failure must precede any BPF write for the uncovered intent"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
        "quiesce: the deterministic shared half must land even on phase-2 failure"
    );
    assert_eq!(
        probes_seen.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the abort probe must run exactly once (best-effort repair attempted)"
    );
}

/// #10512 advisory-25/4: registry retirement must run even with NO kernel
/// map bound. Mapless batch (no `bpf_maps.store`), pre-claimed Worker(0)
/// row, mock stashes a covered intent: execution still records the delete
/// attempt (the recorder intercepts pre-fd-gate) AND retires the claim.
/// Restore the skip and both asserts fail.
#[test]
fn policy_batch_mapless_intent_still_retires_registry_10512() {
    let mut fixture = fixture_10512_lease(231, 43193, 53193, 0xFF0512, 0xCF0512);
    // NOTE: no bpf_maps.store — the session map is unbound (fd -1 path).
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    // Pre-claim the forward row for Worker(0) in the COORDINATOR's registry.
    let key = fixture.forward.key.clone();
    let row = crate::afxdp::bpf_map::session_map_row(&key);
    fixture
        .coordinator
        .steering_owners
        .publish_row_for_test(
            &row,
            &key,
            crate::afxdp::bpf_map::SteeringHolder::Worker(0),
            || Ok(()),
        )
        .expect("pre-claim publishes");
    assert_eq!(
        fixture.coordinator.steering_owners.held_row_count(&key, 0),
        1,
        "fixture must pre-claim one row"
    );
    let decision = fixture.forward.decision.clone();
    let metadata = fixture.forward.metadata.clone();
    let origin = fixture.forward.origin;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker = {
        let commands = Arc::clone(&commands);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                let drained: Vec<WorkerCommand> =
                    { commands.lock().expect("commands").drain(..).collect() };
                for cmd in drained {
                    match cmd {
                        WorkerCommand::DeletePolicyBatch {
                            items,
                            intents,
                            applied,
                            pending,
                            ..
                        } => {
                            intents.lock().expect("intents").push(
                                crate::afxdp::DeferredRedirectDelete {
                                    key: items[0].key.clone(),
                                    decision: decision.clone(),
                                    metadata: metadata.clone(),
                                    origin,
                                    worker_id: 0,
                                },
                            );
                            applied.lock().expect("applied")[0] = true;
                            pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                        }
                        WorkerCommand::ProbePolicyBatch { pending, .. } => {
                            pending.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                        }
                        _ => {}
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        })
    };
    crate::afxdp::bpf_map::clear_session_map_writes();
    let (outcomes, complete, errors) = fixture
        .coordinator
        .session_domain()
        .delete_policy_batch_matches(&fixture.capture(), false);
    stop.store(true, std::sync::atomic::Ordering::Release);
    worker.join().expect("mock worker");
    assert!(
        !complete && outcomes.is_empty(),
        "no conntrack fds: repair fails closed, got complete={complete} outcomes={outcomes:?}"
    );
    assert!(
        errors.iter().any(|e| e == "policy-batch-mirror-failed"),
        "mapless execution must succeed and continue to the mirror verdict, got {errors:?}"
    );
    assert!(
        crate::afxdp::bpf_map::session_map_writes()
            .iter()
            .any(|record| record.value.is_none() && record.key == key),
        "mapless execution must still attempt the delete"
    );
    assert_eq!(
        fixture.coordinator.steering_owners.held_row_count(&key, 0),
        0,
        "mapless execution must retire the collecting worker's claim"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key) && !fixture.shared_has(&fixture.reverse.key),
        "normal path must run the shared loop past execution"
    );
}

/// #10512 scoped HA delete, matched: the entry carrying the captured
/// identity is removed (Applied), and the worker fan-out carries the
/// conditional command with the coordinator-derived companion (no
/// standalone reverse).
#[test]
fn scoped_peer_delete_matched_removes_and_fans_out_conditional_10512() {
    use super::session_import::SyncedDeleteOutcome;
    let mut fixture = fixture_10512_lease(232, 43293, 53293, 0xF10512, 0xC10512);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(
            fixture.forward.key.clone(),
            SyncedDeleteMode::peer_mirror_scoped(fixture.forward.session_id)
                .expect("fixture session_id is non-zero"),
            false,
        );
    // Applied in production; RefusedMirrorDelete here (no BPF fds in unit
    // tests, and scoped deletes are mirror-strict). Either way the
    // identity matched and the shared removal + fan-out below ran.
    assert!(
        matches!(
            outcome,
            SyncedDeleteOutcome::Applied | SyncedDeleteOutcome::RefusedMirrorDelete
        ),
        "matched scoped delete must apply (modulo test-env mirror), got {outcome:?}"
    );
    assert!(
        !fixture.shared_has(&fixture.forward.key),
        "matched forward row must be gone"
    );
    let queued: Vec<WorkerCommand> = commands.lock().expect("commands").drain(..).collect();
    assert_eq!(
        queued.len(),
        1,
        "exactly the conditional fan-out, got {queued:?}"
    );
    match &queued[0] {
        WorkerCommand::DeleteSyncedConditional {
            key,
            expected_id,
            companion,
            ..
        } => {
            assert_eq!(key, &fixture.forward.key, "command must name the forward");
            assert_eq!(
                *expected_id, fixture.forward.session_id,
                "command must carry the captured identity"
            );
            assert_eq!(
                companion.as_ref(),
                Some(&fixture.reverse.key),
                "command must carry the derived companion (no standalone reverse)"
            );
        }
        other => panic!("expected DeleteSyncedConditional, got {other:?}"),
    }
}

/// #15784 RED: the coordinator fan-out must carry the companion incarnation
/// captured BEFORE the reverse shared entry was removed
/// (`removed_reverse_entry`), not a post-delete re-read that normally finds
/// nothing and yields 0. Pre-fix `companion_expected_id` is 0 here despite
/// the fixture publishing a nonzero companion id.
#[test]
fn scoped_peer_delete_captures_companion_id_before_reverse_removal_15784() {
    use super::session_import::SyncedDeleteOutcome;
    let mut fixture = fixture_10512_lease(235, 43593, 53593, 0xF15784, 0xC15784);
    assert_ne!(fixture.reverse.session_id, 0, "fixture companion id");
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(
            fixture.forward.key.clone(),
            SyncedDeleteMode::peer_mirror_scoped(fixture.forward.session_id)
                .expect("fixture session_id is non-zero"),
            false,
        );
    assert!(
        matches!(
            outcome,
            SyncedDeleteOutcome::Applied | SyncedDeleteOutcome::RefusedMirrorDelete
        ),
        "matched scoped delete must apply (modulo test-env mirror), got {outcome:?}"
    );
    let queued: Vec<WorkerCommand> = commands.lock().expect("commands").drain(..).collect();
    assert_eq!(
        queued.len(),
        1,
        "exactly the conditional fan-out, got {queued:?}"
    );
    match &queued[0] {
        WorkerCommand::DeleteSyncedConditional {
            companion_expected_id,
            ..
        } => {
            assert_eq!(
                *companion_expected_id, fixture.reverse.session_id,
                "fan-out must carry the pre-removal companion incarnation, not 0"
            );
        }
        other => panic!("expected DeleteSyncedConditional, got {other:?}"),
    }
}

/// #15784 end-to-end (bounded queue-delay successor-reverse fixture):
/// forward id unchanged, reverse replaced during the queue delay — the
/// coordinator captures the ORIGINAL companion id before removing the
/// reverse shared entry, the worker drains the queued command only after
/// the replacement reverse is live, and the replacement survives while
/// the matched forward is removed.
#[test]
fn scoped_peer_delete_replaced_companion_survives_queue_delay_15784() {
    use super::session_import::SyncedDeleteOutcome;
    let mut fixture = fixture_10512_lease(236, 43693, 53693, 0xF25784, 0xC25784);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(
            fixture.forward.key.clone(),
            SyncedDeleteMode::peer_mirror_scoped(fixture.forward.session_id)
                .expect("fixture session_id is non-zero"),
            false,
        );
    assert!(matches!(
        outcome,
        SyncedDeleteOutcome::Applied | SyncedDeleteOutcome::RefusedMirrorDelete
    ));
    // Worker table: forward still carries the captured id; its companion
    // was REPLACED during the queue delay (different live id).
    let now_ns = 1_000_000_000u64;
    let mut sessions = crate::session::SessionTable::new();
    let key = fixture.forward.key.clone();
    let companion = fixture.reverse.key.clone();
    assert!(sessions.upsert_synced_with_origin(
        fixture.forward.clone().into_session_install(now_ns),
        false,
    ));
    let mut replacement = fixture.reverse.clone();
    replacement.session_id = 0xC99999;
    assert!(sessions.upsert_synced_with_origin(replacement.into_session_install(now_ns), false,));
    assert_eq!(sessions.session_id_for(&key), fixture.forward.session_id);
    assert_eq!(sessions.session_id_for(&companion), 0xC99999);
    // Drain the queued fan-out through the real worker dispatch.
    let forwarding = ForwardingState::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    crate::afxdp::session_glue::apply_worker_commands(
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
    assert_eq!(
        sessions.session_id_for(&key),
        0,
        "matched forward must be removed"
    );
    assert_eq!(
        sessions.session_id_for(&companion),
        0xC99999,
        "replacement companion installed during queue delay must survive"
    );
}

/// #10512 scoped HA delete, mismatched: a live different incarnation
/// survives (RefusedIdentity + counter), shared and worker state untouched.
#[test]
fn scoped_peer_delete_mismatched_survives_and_counts_10512() {
    use super::session_import::SyncedDeleteOutcome;
    let mut fixture = fixture_10512_lease(233, 43393, 53393, 0xF20512, 0xC20512);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    let before = fixture.coordinator.session_delete_refused_identity_total();
    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(fixture.forward.key.clone(), SyncedDeleteMode::peer_mirror_scoped(0xDEADBEEF).expect("non-zero"), false);
    assert!(
        matches!(outcome, SyncedDeleteOutcome::RefusedIdentity),
        "mismatched scoped delete must refuse identity, got {outcome:?}"
    );
    assert!(
        fixture.shared_has(&fixture.forward.key),
        "live entry must survive a mismatched delete"
    );
    assert_eq!(
        fixture.coordinator.session_delete_refused_identity_total(),
        before + 1,
        "identity refusal must count"
    );
    assert!(
        commands.lock().expect("commands").is_empty(),
        "a refused delete must fan out nothing"
    );
}

/// #10512 scoped HA delete, absent forward: StaleForward with NO side
/// effects — no worker fan-out (BPF cleanup would erase a live row in a
/// publish-before-shared window, so the short-circuit precedes it).
#[test]
fn scoped_peer_delete_absent_is_stale_without_side_effects_10512() {
    use super::session_import::SyncedDeleteOutcome;
    let mut fixture = fixture_10512_lease(234, 43493, 53493, 0xF30512, 0xC30512);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    let mut missing = fixture.forward.key.clone();
    missing.src_port = missing.src_port.wrapping_add(1);
    let outcome = fixture
        .coordinator
        .session_domain()
        .delete_synced(missing, SyncedDeleteMode::peer_mirror_scoped(0xF30512).expect("non-zero"), false);
    assert!(
        matches!(outcome, SyncedDeleteOutcome::StaleForward),
        "absent scoped delete must be StaleForward, got {outcome:?}"
    );
    assert!(
        commands.lock().expect("commands").is_empty(),
        "an absent scoped delete must fan out nothing"
    );
    assert!(
        fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse.key),
        "an absent scoped delete must touch nothing"
    );
}

/// #10512 scoped entry with zero identity refuses WITHOUT touching the
/// table: 0 is identity-missing (plan §2.1), and the callee's legacy
/// "0 disables the check" must not leak through this API. #17133: the
/// scoped mode is unconstructible from zero, so the refusal is the
/// constructor's `None`, mapped here exactly as the handler maps it.
#[test]
fn scoped_peer_delete_zero_identity_refuses_without_side_effects_10512() {
    use super::session_import::SyncedDeleteOutcome;
    let mut fixture = fixture_10512_lease(235, 43593, 53593, 0xF40512, 0xC40512);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    fixture.coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );
    assert!(
        SyncedDeleteMode::peer_mirror_scoped(0).is_none(),
        "zero must be identity-missing: no scoped mode may be built from it"
    );
    let outcome = match SyncedDeleteMode::peer_mirror_scoped(0) {
        Some(mode) => fixture
            .coordinator
            .session_domain()
            .delete_synced(fixture.forward.key.clone(), mode, false),
        None => SyncedDeleteOutcome::RefusedIdentity,
    };
    assert!(
        matches!(outcome, SyncedDeleteOutcome::RefusedIdentity),
        "zero-identity scoped delete must refuse, got {outcome:?}"
    );
    assert!(
        fixture.shared_has(&fixture.forward.key) && fixture.shared_has(&fixture.reverse.key),
        "a zero-identity scoped delete must touch nothing"
    );
    assert!(
        commands.lock().expect("commands").is_empty(),
        "a zero-identity scoped delete must fan out nothing"
    );
}

/// Pump every listed worker queue once through the real dispatch loop.
fn pump_list_queues10512(
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
    tables: &mut [SessionTable],
) {
    let forwarding = ForwardingState::default();
    pump_list_queues_with_forwarding10512(queues, tables, &forwarding);
}

fn pump_list_queues_with_forwarding10512(
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
    tables: &mut [SessionTable],
    forwarding: &ForwardingState,
) {
    for (q, t) in queues.iter().zip(tables.iter_mut()) {
        if q.lock().expect("queue").is_empty() {
            continue;
        }
        let ha_state = BTreeMap::new();
        let neighbors = Arc::new(ShardedNeighborMap::new());
        crate::afxdp::session_glue::apply_worker_commands(
            q,
            t,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            forwarding,
            &ha_state,
            &neighbors,
            0,
            &mut VecDeque::new(),
        );
    }
}

/// Run list_sessions_by_policy on a thread while the main thread pumps
/// the worker queues until it returns. Deterministic: the pump runs
/// until the call returns; the bounded one-second worker-ack deadline keeps a
/// stalled worker finite (ack timing varies, outcome does not).
fn call_list_with_pump10512(
    domain: &super::ha::SessionDomain,
    req: &crate::protocol::SessionPolicyListRequest,
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
    tables: &mut [SessionTable],
) -> (
    Vec<crate::protocol::SessionPolicyMatch>,
    bool,
    Vec<String>,
    String,
) {
    call_list_with_forwarding_pump10512(domain, req, queues, tables, &ForwardingState::default())
}

/// Run a policy list with a worker forwarding snapshot that matches the
/// coordinator's published policy view.
fn call_list_with_forwarding_pump10512(
    domain: &super::ha::SessionDomain,
    req: &crate::protocol::SessionPolicyListRequest,
    queues: &[Arc<crate::afxdp::WorkerCommandQueue>],
    tables: &mut [SessionTable],
    forwarding: &ForwardingState,
) -> (
    Vec<crate::protocol::SessionPolicyMatch>,
    bool,
    Vec<String>,
    String,
) {
    let d = domain.clone();
    let r = req.clone();
    let handle = std::thread::spawn(move || d.list_sessions_by_policy(&r));
    while !handle.is_finished() {
        pump_list_queues_with_forwarding10512(queues, tables, forwarding);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    handle.join().expect("list thread")
}

fn install_list_row10512(
    sessions: &mut SessionTable,
    key: &SessionKey,
    policy_id: u32,
    now_ns: u64,
) {
    let mut meta = test_metadata();
    meta.policy_id = policy_id;
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        test_decision(),
        meta,
        SessionOrigin::ForwardFlow,
        now_ns,
        PROTO_TCP,
        0x10,
    ));
}

fn list_req_ha10512(policy_ids: Vec<u32>) -> crate::protocol::SessionPolicyListRequest {
    crate::protocol::SessionPolicyListRequest {
        policy_ids,
        mode: "prepublish".to_string(),
        before_secs: None,
        families: Vec::new(),
        classes: Vec::new(),
        continuation: String::new(),
        ..Default::default()
    }
}

fn prepublish_list_forwarding12072() -> ForwardingState {
    let mut zone_ids = rustc_hash::FxHashMap::default();
    zone_ids.insert("lan".to_string(), TEST_LAN_ZONE_ID);
    zone_ids.insert("wan".to_string(), TEST_WAN_ZONE_ID);
    let rule = |name: &str, policy_id| crate::PolicyRuleSnapshot {
        name: name.to_string(),
        policy_id,
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    };
    let mut forwarding = ForwardingState::default();
    forwarding.zone_name_to_id = zone_ids.clone();
    forwarding.policy = crate::policy::parse_policy_state_with_counters(
        "deny",
        &[rule("tmp", 1), rule("web", 2)],
        &zone_ids,
        &[],
        &crate::policy::PolicyCounterStore::default(),
    )
    .expect("test policy snapshot");
    assert_eq!(
        forwarding
            .policy
            .rule_for_policy_id(1)
            .map(|entry| entry.rule_id.as_str()),
        Some("lan->wan/tmp")
    );
    assert_eq!(
        forwarding
            .policy
            .rule_for_policy_id(2)
            .map(|entry| entry.rule_id.as_str()),
        Some("lan->wan/web")
    );
    forwarding
}

/// A bound shared-only row must contribute to the coverage gap after resolving
/// its stable handle against the coordinator's current policy snapshot.
#[test]
fn coord_list_bound_shared_only_row_reports_incomplete_12072() {
    let forwarding = prepublish_list_forwarding12072();
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(forwarding.clone());
    let q0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(q0.clone())),
        None,
    );

    let key = test_key();
    let session_id = 9001;
    let mut metadata = test_metadata();
    metadata.policy_id = 77;
    metadata.policy_counter = Some(Arc::new(crate::policy::PolicyRuleCounter::with_rule_id(
        "lan->wan/tmp",
    )));
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key,
    decision: test_decision(),
    metadata,
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );

    let domain = coordinator.session_domain();
    let mut table = SessionTable::new();
    let (rows, complete, errors, continuation) = call_list_with_forwarding_pump10512(
        &domain,
        &list_req_ha10512(vec![1]),
        &[q0],
        std::slice::from_mut(&mut table),
        &forwarding,
    );
    // #18792 (Component 5): `list_sessions_by_policy` walks `ShardedSharedSessions`
    // directly for un-materialized matching rows, returning them completely
    // without the obsolete `"shared-synced-map-uncovered"` error.
    assert_eq!(
        rows.len(),
        1,
        "#18792: shared-only bound tmp row must be returned from ShardedSharedSessions"
    );
    assert_eq!(rows[0].expected_rt_flow_session_id, session_id);
    assert!(
        complete,
        "#18792: walking ShardedSharedSessions makes coverage complete"
    );
    assert!(
        errors.is_empty(),
        "#18792: shared-only rows must not report shared-synced-map-uncovered: {errors:?}"
    );
    assert!(
        continuation.is_empty(),
        "single-page response has no continuation token"
    );
}

/// A bound SyncImport whose admission-time scalar aliases tmp must list only
/// under web's current stable-rule ID.
#[test]
fn coord_list_bound_sync_import_resolves_current_policy_id_12072() {
    let forwarding = prepublish_list_forwarding12072();
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(forwarding.clone());
    let q0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(q0.clone())),
        None,
    );

    let key = test_key();
    let mut metadata = test_metadata();
    metadata.policy_id = 1; // Admission scalar aliases tmp; stable identity is web.
    metadata.policy_counter = Some(Arc::new(crate::policy::PolicyRuleCounter::with_rule_id(
        "lan->wan/web",
    )));
    let mut table = SessionTable::new();
    assert!(table.install_with_protocol_with_origin(
        key.clone(),
        test_decision(),
        metadata.clone(),
        SessionOrigin::SyncImport,
        1_000_000_000,
        PROTO_TCP,
        0x10,
    ));
    let session_id = table.session_id_for(&key);
    assert_ne!(session_id, 0, "fixture must mint a live session identity");
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
    decision: test_decision(),
    metadata,
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );

    let domain = coordinator.session_domain();
    let (rows, complete, errors, continuation) = call_list_with_forwarding_pump10512(
        &domain,
        &list_req_ha10512(vec![1]),
        &[q0.clone()],
        std::slice::from_mut(&mut table),
        &forwarding,
    );
    assert!(
        rows.is_empty(),
        "LIST[1] must not match web's admission-time scalar"
    );
    assert!(
        complete,
        "the excluded scalar alias does not make coverage incomplete"
    );
    assert!(errors.is_empty(), "unexpected LIST[1] errors: {errors:?}");
    assert!(
        continuation.is_empty(),
        "an empty response has no page token"
    );

    let (rows, complete, errors, continuation) = call_list_with_forwarding_pump10512(
        &domain,
        &list_req_ha10512(vec![2]),
        &[q0],
        std::slice::from_mut(&mut table),
        &forwarding,
    );
    assert!(complete, "the resolved web row has complete coverage");
    assert!(errors.is_empty(), "unexpected LIST[2] errors: {errors:?}");
    assert!(continuation.is_empty(), "one row has no continuation");
    assert_eq!(rows.len(), 1, "LIST[2] returns the bound web row");
    assert_eq!(rows[0].policy_id, 2, "wire policy_id is the current web id");
    assert_eq!(rows[0].expected_rt_flow_session_id, session_id);
}

/// Coordinator fan-out merges rows across workers and dedups the same
/// (key, identity) replica found in two tables.
#[test]
fn coord_list_fans_out_merges_and_dedups_10512() {
    let now_ns = 1_000_000_000u64;
    let mut coordinator = Coordinator::new();
    let q0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let q1 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(q0.clone())),
        None,
    );
    coordinator.workers.register(
        1,
        WorkerRuntimeRecord::for_test(test_worker_handle(q1.clone())),
        None,
    );
    let mut t0 = SessionTable::new();
    let mut t1 = SessionTable::new();
    let shared = test_key();
    install_list_row10512(&mut t0, &shared, 5, now_ns);
    // Same key first-installed in the second table: both fresh tables
    // mint id 1, so this is a true (key, id) replica.
    install_list_row10512(&mut t1, &shared, 5, now_ns);
    let mut other = test_key();
    other.src_port = other.src_port.wrapping_add(7);
    install_list_row10512(&mut t1, &other, 6, now_ns);

    let domain = coordinator.session_domain();
    let (rows, complete, errs, cont) = call_list_with_pump10512(
        &domain,
        &list_req_ha10512(vec![5, 6]),
        &[q0, q1],
        &mut [t0, t1],
    );
    assert!(
        errs.is_empty(),
        "clean fan-out must error nothing, got {errs:?}"
    );
    assert!(complete, "pumped fan-out must complete");
    assert!(cont.is_empty(), "two rows need no continuation");
    assert_eq!(rows.len(), 2, "merged rows with the replica deduped");
    let mut policies: Vec<u32> = rows.iter().map(|r| r.policy_id).collect();
    policies.sort_unstable();
    assert_eq!(policies, vec![5, 6]);
}

/// A shared peer row without a stable rule binding is excluded from
/// prepublish ID-keyed reads; legacy reads retain the scalar coverage fence.
#[test]
fn coord_list_unbound_peer_row_excluded_from_prepublish_12072() {
    let now_ns = 1_000_000_000u64;
    let mut coordinator = Coordinator::new();
    let q0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(q0.clone())),
        None,
    );
    let publish = |key: SessionKey, policy_id: u32, session_id: u64| {
        let mut metadata = test_metadata();
        metadata.policy_id = policy_id;
        let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key,
        decision: test_decision(),
        metadata,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 0,
        session_id,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
        persistent_lease_hold: None,
            source_nat_static: None,
        };
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &entry,
        );
    };

    let mut unrelated_key = test_key();
    unrelated_key.src_port = unrelated_key.src_port.wrapping_add(1);
    publish(unrelated_key, 6, 60);

    let coverage_domain = coordinator.session_domain();
    let coverage_request = list_req_ha10512(vec![5]);
    let mut coverage_table = SessionTable::new();
    let (rows, complete, errors, continuation) = call_list_with_pump10512(
        &coverage_domain,
        &coverage_request,
        std::slice::from_ref(&q0),
        std::slice::from_mut(&mut coverage_table),
    );
    assert!(rows.is_empty(), "the worker has no policy-5 row");
    assert!(
        complete,
        "an out-of-scope shared row does not break coverage"
    );
    assert!(
        errors.is_empty(),
        "out-of-scope rows are not READ errors: {errors:?}"
    );
    assert!(
        continuation.is_empty(),
        "an empty response has no page token"
    );

    let mut covered_table = SessionTable::new();
    let mut key = test_key();
    key.src_port = key.src_port.wrapping_add(2);
    install_list_row10512(&mut covered_table, &key, 5, now_ns);
    let session_id = covered_table.session_id_for(&key);
    assert_ne!(session_id, 0, "fixture must mint a live identity");
    publish(key.clone(), 5, session_id);

    let domain = coordinator.session_domain();
    let request = list_req_ha10512(vec![5]);
    let mut empty_table = SessionTable::new();
    let (rows, complete, errors, continuation) = call_list_with_pump10512(
        &domain,
        &request,
        std::slice::from_ref(&q0),
        std::slice::from_mut(&mut empty_table),
    );
    assert!(
        rows.is_empty(),
        "the unbound shared row has no stable rule identity"
    );
    assert!(
        complete,
        "prepublish matching must exclude the ambiguous peer-synced policy_id"
    );
    assert!(
        errors.is_empty(),
        "an excluded unbound row is not an incomplete READ: {errors:?}"
    );
    assert!(
        continuation.is_empty(),
        "an empty response has no page token"
    );

    let mut legacy_request = request.clone();
    legacy_request.mode = "legacy".to_string();
    legacy_request.before_secs = Some(0);
    let (rows, complete, errors, _) = call_list_with_pump10512(
        &domain,
        &legacy_request,
        std::slice::from_ref(&q0),
        std::slice::from_mut(&mut empty_table),
    );
    // #18792 (Component 5): legacy mode returns matching un-materialized shared
    // rows directly (complete = true, zero shared-synced-map-uncovered errors).
    assert_eq!(
        rows.len(),
        1,
        "#18792: matching legacy shared row must be returned directly"
    );
    assert_eq!(rows[0].expected_rt_flow_session_id, session_id);
    assert!(
        complete,
        "#18792: legacy scan covering ShardedSharedSessions is complete"
    );
    assert!(
        errors.is_empty(),
        "#18792: legacy scan covering ShardedSharedSessions must report no coverage gap, got {errors:?}"
    );

    let (rows, complete, errors, _) = call_list_with_pump10512(
        &domain,
        &request,
        std::slice::from_ref(&q0),
        std::slice::from_mut(&mut covered_table),
    );
    assert!(
        errors.is_empty(),
        "worker-local coverage is complete: {errors:?}"
    );
    assert!(
        complete,
        "a shared row captured by a worker remains complete"
    );
    assert_eq!(rows.len(), 1, "the worker returns the covered matching row");
    assert_eq!(rows[0].expected_rt_flow_session_id, session_id);
}

/// Coordinator pages beyond 4096 rows: first page + continuation, then
/// the terminal page (complete, no continuation).
#[test]
fn coord_list_pages_beyond_4096_10512() {
    let now_ns = 1_000_000_000u64;
    let mut coordinator = Coordinator::new();
    let q0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(q0.clone())),
        None,
    );
    let mut table = SessionTable::new();
    for i in 0..4100u32 {
        let mut key = test_key();
        key.src_port = 10000u16.wrapping_add(i as u16);
        install_list_row10512(&mut table, &key, 5, now_ns);
    }
    let domain = coordinator.session_domain();
    let (page1, complete1, errs1, cont1) = call_list_with_pump10512(
        &domain,
        &list_req_ha10512(vec![5]),
        std::slice::from_ref(&q0),
        std::slice::from_mut(&mut table),
    );
    assert!(errs1.is_empty(), "page 1 must error nothing, got {errs1:?}");
    assert_eq!(page1.len(), 4096, "first page holds PAGE_ROWS");
    assert!(!complete1, "partial page must not report complete");
    assert!(!cont1.is_empty(), "partial page must continue");
    // Terminal page needs no pump (continuation resumes the capture).
    let mut req2 = list_req_ha10512(vec![5]);
    req2.continuation = cont1;
    let (page2, complete2, errs2, cont2) = domain.list_sessions_by_policy(&req2);
    assert!(errs2.is_empty(), "page 2 must error nothing, got {errs2:?}");
    assert_eq!(page2.len(), 4, "terminal page holds the rest");
    assert!(complete2, "terminal page must complete");
    assert!(cont2.is_empty(), "terminal page continues nothing");
    let ids: std::collections::HashSet<u64> = page1
        .iter()
        .chain(page2.iter())
        .map(|r| r.expected_rt_flow_session_id)
        .collect();
    assert_eq!(ids.len(), 4100, "all rows distinct across pages");
}

/// #19420: >8192 matching rows (3+ pages) must rotate to a strictly distinct,
/// monotonic single-use continuation token on EVERY intermediate page,
/// reconstruct all rows without loss or duplication, drop the capture on the
/// final page, and reject replay of every consumed token.
#[test]
fn coord_list_rotates_continuation_tokens_across_3plus_pages_19420() {
    let now_ns = 1_000_000_000u64;
    let total_rows = 12_500u32; // 4 pages: 4096 + 4096 + 4096 + 212
    let mut coordinator = Coordinator::new();
    let q0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(q0.clone())),
        None,
    );
    let mut table = SessionTable::new();
    for i in 0..total_rows {
        let mut key = test_key();
        key.src_port = 10000u16.wrapping_add(i as u16);
        install_list_row10512(&mut table, &key, 5, now_ns);
    }
    let domain = coordinator.session_domain();

    let (page1, complete1, errs1, cont1) = call_list_with_pump10512(
        &domain,
        &list_req_ha10512(vec![5]),
        std::slice::from_ref(&q0),
        std::slice::from_mut(&mut table),
    );
    assert!(errs1.is_empty(), "page 1 errs: {errs1:?}");
    assert_eq!(page1.len(), 4096);
    assert!(!complete1);
    assert!(!cont1.is_empty());
    assert_eq!(domain.policy_capture_count(), 1);

    let mut page_lens = vec![page1.len()];
    let mut all_ids: std::collections::HashSet<u64> =
        page1.iter().map(|r| r.expected_rt_flow_session_id).collect();
    let mut issued_tokens = vec![cont1.clone()];
    let mut seen_tokens: std::collections::HashSet<String> =
        std::iter::once(cont1.clone()).collect();
    let mut cur_token = cont1;

    while !cur_token.is_empty() {
        let mut req = list_req_ha10512(vec![5]);
        req.continuation = cur_token.clone();
        let (page, complete, errs, next) = domain.list_sessions_by_policy(&req);
        assert!(errs.is_empty(), "continuation errs: {errs:?}");
        page_lens.push(page.len());
        for row in &page {
            assert!(
                all_ids.insert(row.expected_rt_flow_session_id),
                "duplicate id {} across pages",
                row.expected_rt_flow_session_id
            );
        }
        if next.is_empty() {
            assert!(complete, "terminal page must report complete");
            assert_eq!(domain.policy_capture_count(), 0, "capture dropped on final page");
        } else {
            assert!(!complete, "intermediate page must not report complete");
            assert!(
                seen_tokens.insert(next.clone()),
                "intermediate page reused continuation token {next:?}"
            );
            assert!(
                next > cur_token,
                "rotated token {next:?} must be strictly monotonic after {cur_token:?}"
            );
            issued_tokens.push(next.clone());
            assert_eq!(domain.policy_capture_count(), 1);
        }
        cur_token = next;
    }

    assert_eq!(page_lens, vec![4096, 4096, 4096, 212]);
    assert_eq!(issued_tokens.len(), 3, "4 pages require 3 distinct tokens");
    assert_eq!(all_ids.len(), total_rows as usize);

    // Every consumed token (including intermediate and final) must reject replay.
    for stale in &issued_tokens {
        let mut replay = list_req_ha10512(vec![5]);
        replay.continuation = stale.clone();
        let (rows, complete, errs, next) = domain.list_sessions_by_policy(&replay);
        assert!(rows.is_empty(), "replay of {stale} must return zero rows");
        assert!(!complete, "replay of {stale} must not complete");
        assert_eq!(errs, vec!["stale-capture".to_string()]);
        assert!(next.is_empty(), "replay of {stale} must not continue");
    }
}

/// #19420: exact page-size boundaries (PAGE_ROWS, PAGE_ROWS+1, 2*PAGE_ROWS,
/// 2*PAGE_ROWS+1, 3*PAGE_ROWS) reconstruct exact row counts with distinct
/// single-use tokens.
#[test]
fn coord_list_exact_page_boundaries_19420() {
    let now_ns = 1_000_000_000u64;
    for (total, want_lens) in [
        (4096u32, vec![4096usize]),
        (4097u32, vec![4096, 1]),
        (8192u32, vec![4096, 4096]),
        (8193u32, vec![4096, 4096, 1]),
        (12288u32, vec![4096, 4096, 4096]),
    ] {
        let mut coordinator = Coordinator::new();
        let q0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        coordinator.workers.register(
            0,
            WorkerRuntimeRecord::for_test(test_worker_handle(q0.clone())),
            None,
        );
        let mut table = SessionTable::new();
        for i in 0..total {
            let mut key = test_key();
            key.src_port = 10000u16.wrapping_add(i as u16);
            install_list_row10512(&mut table, &key, 5, now_ns);
        }
        let domain = coordinator.session_domain();
        let (page1, mut complete, errs1, mut token) = call_list_with_pump10512(
            &domain,
            &list_req_ha10512(vec![5]),
            std::slice::from_ref(&q0),
            std::slice::from_mut(&mut table),
        );
        assert!(errs1.is_empty(), "total={total} page 1 errs: {errs1:?}");
        let mut got_lens = vec![page1.len()];
        let mut ids: std::collections::HashSet<u64> =
            page1.iter().map(|r| r.expected_rt_flow_session_id).collect();
        let mut tokens = Vec::new();
        let mut seen = std::collections::HashSet::new();
        if !token.is_empty() {
            assert!(!complete, "total={total} page 1 with token must be incomplete");
            seen.insert(token.clone());
            tokens.push(token.clone());
        } else {
            assert!(complete, "total={total} single-page capture must complete");
            assert_eq!(domain.policy_capture_count(), 0);
        }

        while !token.is_empty() {
            let mut req = list_req_ha10512(vec![5]);
            req.continuation = token.clone();
            let (page, done_complete, errs, next) = domain.list_sessions_by_policy(&req);
            assert!(errs.is_empty(), "total={total} continuation errs: {errs:?}");
            got_lens.push(page.len());
            for row in &page {
                assert!(ids.insert(row.expected_rt_flow_session_id));
            }
            if !next.is_empty() {
                assert!(!done_complete);
                assert!(
                    seen.insert(next.clone()),
                    "total={total} repeated token {next:?}"
                );
                tokens.push(next.clone());
            }
            complete = done_complete;
            token = next;
        }
        assert!(complete, "total={total} final page must complete");
        assert_eq!(got_lens, want_lens, "total={total} page lengths");
        assert_eq!(ids.len(), total as usize, "total={total} unique rows");
        assert_eq!(domain.policy_capture_count(), 0, "total={total} capture cleared");

        // Replaying any consumed token must fail closed.
        for stale in &tokens {
            let mut replay = list_req_ha10512(vec![5]);
            replay.continuation = stale.clone();
            let (rows, done_complete, errs, next) = domain.list_sessions_by_policy(&replay);
            assert!(rows.is_empty() && !done_complete && next.is_empty());
            assert_eq!(errs, vec!["stale-capture".to_string()]);
        }
    }
}

/// #19420: walking the full POLICY_READ_CAPTURE_LIMIT (262,144 rows = 64 pages)
/// rotates 63 strictly distinct monotonic tokens and preserves incomplete
/// `capture-limit` error metadata cleanly through the terminal page.
#[test]
fn coord_list_full_64_page_capture_ceiling_19420() {
    let coordinator = Coordinator::new();
    let domain = coordinator.session_domain();
    let total = crate::afxdp::POLICY_READ_CAPTURE_LIMIT;
    let rows: Vec<crate::protocol::SessionPolicyMatch> = (0..total)
        .map(|i| crate::protocol::SessionPolicyMatch {
            addr_family: 4,
            routing_domain: 0,
            policy_id: 5,
            expected_rt_flow_session_id: (i as u64) + 1,
            created_ns: 1_000_000_000,
            tuple: crate::protocol::SessionPolicyTuple {
                addr_family: 4,
                protocol: 6,
                src_ip: "10.0.0.1".to_string(),
                dst_ip: "10.0.0.2".to_string(),
                src_port: (i & 0xFFFF) as u16,
                dst_port: 80u16.wrapping_add((i >> 16) as u16),
                ..Default::default()
            },
            ..Default::default()
        })
        .collect();

    let t0 = 1_000_000_000u64;
    let (page1, complete1, errs1, mut token) =
        domain.test_finish_policy_page1_at(rows, vec!["capture-limit".to_string()], false, t0);
    assert_eq!(page1.len(), 4096);
    assert!(!complete1);
    assert_eq!(errs1, vec!["capture-limit".to_string()]);
    assert!(!token.is_empty());

    let mut pages = 1usize;
    let mut collected = page1.len();
    let mut expected_next_id = 4097u64;
    let mut seen_tokens: std::collections::HashSet<String> =
        std::iter::once(token.clone()).collect();
    let mut last_complete = complete1;
    let mut last_errs = errs1;

    while !token.is_empty() {
        let (page, complete, errs, next) =
            domain.test_continue_policy_page_at(&token, t0 + (pages as u64) * 1_000_000);
        pages += 1;
        assert_eq!(page.len(), 4096, "page {pages} must hold 4096 rows");
        assert_eq!(page[0].expected_rt_flow_session_id, expected_next_id);
        expected_next_id += page.len() as u64;
        collected += page.len();
        if !next.is_empty() {
            assert!(!complete);
            assert!(
                seen_tokens.insert(next.clone()),
                "page {pages} repeated token {next:?}"
            );
            assert!(next > token);
        }
        last_complete = complete;
        last_errs = errs;
        token = next;
    }

    assert_eq!(pages, 64, "262,144 / 4096 = 64 pages");
    assert_eq!(seen_tokens.len(), 63, "64 pages mint 63 distinct tokens");
    assert_eq!(collected, total);
    assert!(!last_complete, "overflowed capture must remain incomplete");
    assert_eq!(last_errs, vec!["capture-limit".to_string()]);
    assert_eq!(domain.policy_capture_count(), 0);
}

/// #19420: policy capture TTL refresh across active walks (genuinely
/// RED-on-revert if `last_used_ns` refresh is removed), idle TTL expiry +
/// prune, absolute max-age expiry across slow-dribble walks, bounded LRU
/// eviction (cap = 4), and direct `Coordinator::stop_inner(false)` teardown
/// clear with strictly monotonic post-stop tokens. Uses explicit monotonic
/// nanosecond timestamps so results are immune to fresh-VM uptime < 121 s.
#[test]
fn coord_list_capture_ttl_lru_and_clear_19420() {
    const SEC: u64 = 1_000_000_000;

    let make_rows = |n: usize, base_id: u64| -> Vec<crate::protocol::SessionPolicyMatch> {
        (0..n)
            .map(|i| crate::protocol::SessionPolicyMatch {
                addr_family: 4,
                routing_domain: 0,
                policy_id: 5,
                expected_rt_flow_session_id: base_id + i as u64,
                created_ns: 1_000_000_000,
                tuple: crate::protocol::SessionPolicyTuple {
                    addr_family: 4,
                    protocol: 6,
                    src_ip: "10.0.0.1".to_string(),
                    dst_ip: "10.0.0.2".to_string(),
                    src_port: (i & 0xFFFF) as u16,
                    dst_port: 80,
                    ..Default::default()
                },
                ..Default::default()
            })
            .collect()
    };

    let mut coordinator = Coordinator::new();
    let domain = coordinator.session_domain().clone();

    // 1. Active walk refreshes idle TTL: page 1 at t0, page 2 at t0+25s
    //    (<=30s idle; refreshes last_used_ns = t0+25s), page 3 at t0+50s
    //    (25s since page 2 <= 30s idle, 50s total <= 120s max age). If
    //    `capture.last_used_ns = now_ns` is deleted, page 3 sees 50s > 30s
    //    and fails RED with stale-capture.
    let t0 = 1_000 * SEC;
    let (_, _, _, tok1) =
        domain.test_finish_policy_page1_at(make_rows(8193, 1), Vec::new(), true, t0);
    let (p2, complete2, errs2, tok2) = domain.test_continue_policy_page_at(&tok1, t0 + 25 * SEC);
    assert_eq!(p2.len(), 4096);
    assert!(!complete2 && errs2.is_empty() && !tok2.is_empty() && tok2 != tok1);
    let (p3, complete3, errs3, tok3) = domain.test_continue_policy_page_at(&tok2, t0 + 50 * SEC);
    assert_eq!(p3.len(), 1);
    assert!(complete3 && errs3.is_empty() && tok3.is_empty());
    assert_eq!(domain.policy_capture_count(), 0);

    // 2. Idle expiry (>30s) reclaimed by periodic prune helper.
    let t1 = 2_000 * SEC;
    let (_, _, _, idle_tok) =
        domain.test_finish_policy_page1_at(make_rows(4097, 100_000), Vec::new(), true, t1);
    assert_eq!(domain.policy_capture_count(), 1);
    domain.test_prune_policy_captures_at(t1 + 31 * SEC);
    assert_eq!(domain.policy_capture_count(), 0);
    let (rows, complete, errs, next) =
        domain.test_continue_policy_page_at(&idle_tok, t1 + 31 * SEC);
    assert!(rows.is_empty() && !complete && next.is_empty());
    assert_eq!(errs, vec!["stale-capture".to_string()]);

    // 3. Absolute max-age expiry (>120s) rejects a slow-dribble walk even when
    //    every inter-page gap stays <= 25s (inside the 30s idle window).
    let t2 = 3_000 * SEC;
    let (_, _, _, mut dribble_tok) =
        domain.test_finish_policy_page1_at(make_rows(5 * 4096 + 1, 200_000), Vec::new(), true, t2);
    for step in 1..=4u64 {
        let (rows, complete, errs, next) =
            domain.test_continue_policy_page_at(&dribble_tok, t2 + step * 25 * SEC);
        assert_eq!(rows.len(), 4096, "step {step} at {}s must succeed", step * 25);
        assert!(!complete && errs.is_empty() && !next.is_empty());
        dribble_tok = next;
    }
    // Step 5 at t2+125s: idle gap is 25s <= 30s, but total age 125s > 120s.
    let (rows, complete, errs, next) =
        domain.test_continue_policy_page_at(&dribble_tok, t2 + 125 * SEC);
    assert!(rows.is_empty() && !complete && next.is_empty());
    assert_eq!(errs, vec!["stale-capture".to_string()]);
    assert_eq!(domain.policy_capture_count(), 0);

    // 4. Bounded capacity (cap = 4) with true LRU eviction: create c1..c4 at
    //    t3+1s..+4s, touch c1 at t3+5s so c2 becomes strictly LRU, then insert
    //    c5 at t3+6s -> c2 is evicted while c1_next/c3/c4/c5 survive.
    let t3 = 4_000 * SEC;
    let (_, _, _, c1) =
        domain.test_finish_policy_page1_at(make_rows(8193, 300_000), Vec::new(), true, t3 + SEC);
    let (_, _, _, c2) = domain.test_finish_policy_page1_at(
        make_rows(4097, 400_000),
        Vec::new(),
        true,
        t3 + 2 * SEC,
    );
    let (_, _, _, c3) = domain.test_finish_policy_page1_at(
        make_rows(4097, 500_000),
        Vec::new(),
        true,
        t3 + 3 * SEC,
    );
    let (_, _, _, c4) = domain.test_finish_policy_page1_at(
        make_rows(4097, 600_000),
        Vec::new(),
        true,
        t3 + 4 * SEC,
    );
    assert_eq!(domain.policy_capture_count(), 4);
    let (_, _, _, c1_next) = domain.test_continue_policy_page_at(&c1, t3 + 5 * SEC);
    assert!(!c1_next.is_empty());
    let (_, _, _, c5) = domain.test_finish_policy_page1_at(
        make_rows(4097, 700_000),
        Vec::new(),
        true,
        t3 + 6 * SEC,
    );
    assert_eq!(domain.policy_capture_count(), 4);
    let (_, _, errs_c2, _) = domain.test_continue_policy_page_at(&c2, t3 + 7 * SEC);
    assert_eq!(errs_c2, vec!["stale-capture".to_string()], "c2 must be LRU-evicted");
    for live in [c1_next, c3, c4, c5] {
        let (rows, complete, errs, next) = domain.test_continue_policy_page_at(&live, t3 + 8 * SEC);
        assert!(complete && errs.is_empty() && next.is_empty() && !rows.is_empty());
    }
    assert_eq!(domain.policy_capture_count(), 0);

    // 5. Direct `Coordinator::stop_inner(false)` teardown clears retained
    //    captures while keeping post-stop token allocation strictly monotonic.
    let t4 = 5_000 * SEC;
    let (_, _, _, pre_stop) =
        domain.test_finish_policy_page1_at(make_rows(4097, 800_000), Vec::new(), true, t4);
    assert_eq!(domain.policy_capture_count(), 1);
    coordinator.stop_inner(false);
    assert_eq!(domain.policy_capture_count(), 0, "stop_inner must clear policy captures");
    let (rows, complete, errs, next) = domain.test_continue_policy_page_at(&pre_stop, t4 + SEC);
    assert!(rows.is_empty() && !complete && next.is_empty());
    assert_eq!(errs, vec!["stale-capture".to_string()]);
    let (_, _, _, post_stop) =
        domain.test_finish_policy_page1_at(make_rows(4097, 900_000), Vec::new(), true, t4 + 2 * SEC);
    assert!(post_stop > pre_stop, "tokens must stay monotonic across stop_inner");
    coordinator.stop_inner(false);
    assert_eq!(domain.policy_capture_count(), 0);
}

/// An unpumped (stalled) worker reaches the bounded one-second ack deadline:
/// the READ is incomplete with a worker-ack-timeout error, never a hang.
#[test]
fn coord_list_unacked_worker_times_out_incomplete_10512() {
    let mut coordinator = Coordinator::new();
    let q0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(q0.clone())),
        None,
    );
    let domain = coordinator.session_domain();
    let (rows, complete, errs, _) = domain.list_sessions_by_policy(&list_req_ha10512(vec![5]));
    assert!(rows.is_empty(), "unacked scan must return no rows");
    assert!(!complete, "unacked scan must not complete");
    assert!(
        errs.iter().any(|e| e.starts_with("worker-ack-timeout")),
        "unacked scan must name the timeout, got {errs:?}"
    );
}

/// Empty policy ids return the authoritative empty without fanning out
/// (no workers needed, no errors).
#[test]
fn coord_list_empty_ids_returns_authoritative_empty_10512() {
    let coordinator = Coordinator::new();
    let domain = coordinator.session_domain();
    let (rows, complete, errs, cont) =
        domain.list_sessions_by_policy(&list_req_ha10512(Vec::new()));
    assert!(rows.is_empty());
    assert!(complete, "empty ids must complete");
    assert!(
        errs.is_empty(),
        "empty ids must error nothing, got {errs:?}"
    );
    assert!(cont.is_empty());
}

/// clear_mirror enumerates helper-owned rows natively: the same bare
/// tuple in two routing domains are distinct keys and one clear
/// removes every row, leaving all shared maps empty (#5304).
#[test]
fn clear_mirror_removes_same_tuple_in_two_domains_10512() {
    let coordinator = Coordinator::new();
    let base = test_key();
    for domain in [7u32, 8u32] {
        let mut key = base.clone();
        key.routing_domain = domain;
        let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key,
        decision: test_decision(),
        metadata: test_metadata(),
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 0,
        session_id: 0xC1EA9000 + domain as u64,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
        persistent_lease_hold: None,
            source_nat_static: None,
        };
        crate::afxdp::shared_ops::publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &entry,
        );
    }
    assert_eq!(
        coordinator.sessions.synced.lock().expect("synced").len(),
        2,
        "fixture must hold both domain rows"
    );
    let domain = coordinator.session_domain();
    let counts = domain.clear_mirror().expect("clear must succeed");
    assert_eq!(counts, (0, 0), "no BPF maps bound in unit tests");
    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .is_empty(),
        "clear must empty the shared synced map"
    );
    assert!(
        coordinator.sessions.nat.lock().expect("nat").is_empty(),
        "clear must empty the shared nat map"
    );
    assert!(
        coordinator
            .sessions
            .forward_wire
            .lock()
            .expect("wire")
            .is_empty(),
        "clear must empty the shared forward-wire map"
    );
}

/// P3: a failing BPF sweep fails the clear WITHOUT touching
/// authority — shared rows are retained for retry, and the verb
/// reports ok=false (never a masked complete).
#[test]
fn clear_mirror_bpf_failure_retains_authority_10512() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0xC1EA9,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    crate::afxdp::shared_ops::publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    // i32::MAX: a bound-but-bogus fd (EBADF on first syscall, #10590
    // precedent) — exercises the production error leg unprivileged.
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            conntrack_v4_fd: Some(crate::afxdp::bpf_map::OwnedFd { fd: i32::MAX }),
            conntrack_v6_fd: Some(crate::afxdp::bpf_map::OwnedFd { fd: i32::MAX }),
            ..Default::default()
        }));
    let domain = coordinator.session_domain();
    let err = domain
        .clear_mirror()
        .expect_err("BPF failure must fail the clear");
    assert!(
        err.contains("conntrack"),
        "error must name the failing sweep, got {err}"
    );
    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .contains_key(&key),
        "failed clear must retain shared authority"
    );
}

/// #16649: a table above the old single-shot cap used to fail with
/// `clear-cap-exceeded` and revoke nothing. The paged clear must
/// instead revoke EVERY row in bounded batches under one fence.
/// This cell seeds 5 rows and clears with batch=2 (three rounds:
/// 2+2+1), then asserts every shared map is empty and the BPF
/// counts are the helper-confirmed (0,0) with no BPF maps bound.
/// Ports vary per row (not routing domains) so each row is a
/// distinct bare tuple and its synthesized reverse companion is
/// distinct too — the forward+reverse publish is what makes the
/// shared table hold 2× the logical sessions, so exercising
/// distinct tuples is the honest shape of the over-cap table.
///
/// FAIL-ON-REVERT: restoring the single-shot cap check
/// (`keys.len() > cap -> clear-cap-exceeded`) makes this cell fail
/// at `expect` (5 rows over batch 2 refused); restoring the cap
/// check at the production 262,144 while keeping the loop makes
/// the batch=2 rounds refuse on round 1 for the same reason.
#[test]
fn clear_mirror_over_old_cap_pages_to_empty_16649() {
    let coordinator = Coordinator::new();
    for i in 0..5u16 {
        let mut key = test_key();
        key.src_port = 40000 + i;
        let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key,
        decision: test_decision(),
        metadata: test_metadata(),
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 0,
        session_id: 0xC1EA9000 + i as u64,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
        persistent_lease_hold: None,
            source_nat_static: None,
        };
        crate::afxdp::shared_ops::publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &entry,
        );
    }
    // publish_shared_session stores only the forward row in `synced`
    // (reverse companions are separate publish calls), so 5 rows.
    assert_eq!(
        coordinator.sessions.synced.lock().expect("synced").len(),
        5,
        "fixture must hold all 5 rows"
    );
    let domain = coordinator.session_domain();
    let counts = domain
        .clear_mirror_with_batch(2)
        .expect("over-old-cap clear must succeed in bounded rounds");
    assert_eq!(counts, (0, 0), "no BPF maps bound in unit tests");
    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .is_empty(),
        "paged clear must empty the shared synced map"
    );
    assert!(
        coordinator.sessions.nat.lock().expect("nat").is_empty(),
        "paged clear must empty the shared nat map"
    );
    assert!(
        coordinator
            .sessions
            .forward_wire
            .lock()
            .expect("wire")
            .is_empty(),
        "paged clear must empty the shared forward-wire map"
    );
}

/// #16649: batch=0 would loop forever on a non-empty table, so it
/// is refused before the fence/BPF sweep and touches nothing.
#[test]
fn clear_mirror_zero_batch_refused_untouched_16649() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0xC1EA9,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    crate::afxdp::shared_ops::publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    let domain = coordinator.session_domain();
    let err = domain
        .clear_mirror_with_batch(0)
        .expect_err("zero batch must be refused");
    assert_eq!(err, "clear-batch-zero");
    assert_eq!(
        coordinator.sessions.synced.lock().expect("synced").len(),
        1,
        "zero-batch refusal must touch nothing"
    );
}
/// #17682: a paged clear must stop when a round does not shrink the
/// shared synced map, returning an error instead of re-enumerating rows
/// while holding the global tuple fence forever.
///
/// FAIL-ON-REVERT: the one-shot override reports `Applied` without
/// shrinking the map, modeling a same-key HA re-publish after deletion.
/// Without the count check, the old loop retries, removes the row on its
/// next round, and returns success instead of the expected error.
#[test]
fn clear_mirror_refuses_no_progress_batch_17682() {
    let coordinator = Coordinator::new();
    let key = test_key();
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
        decision: test_decision(),
        metadata: test_metadata(),
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 0,
        session_id: 0xC1EA9,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        source_nat_static: None,
    };
    crate::afxdp::shared_ops::publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );

    let domain = coordinator.session_domain();
    let _outcome_override_guard = domain
        .override_next_synced_delete_for_test(super::session_import::SyncedDeleteOutcome::Applied);
    let err = domain
        .clear_mirror_with_batch(1)
        .expect_err("a no-progress batch must not be retried indefinitely");
    assert_eq!(err, "clear-no-progress");
    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("synced")
            .contains_key(&key),
        "declined row must remain authoritative for retry"
    );
    assert!(
        crate::afxdp::bpf_map::global_tuple_gate()
            .with_publish(&key, || ())
            .is_ok(),
        "clear must release the tuple fence on its error path"
    );
}

/// #10612: the HA import ingress refuses a stale post-purge replay before
/// shared publication or worker fan-out, while a current-zone import applies.
///
/// The rotation purge retains no tombstone, so a pre-purge snapshot row
/// re-imported after the purge must be dropped at this ingress — the import
/// counterpart to the bring-up replay filter and the worker `UpsertSynced`
/// fence. Fail-open for unvalidated/empty snapshots is pinned at the
/// predicate level (`stale_replay_fence_admits_live_and_exempt_rows_10612`).
///
/// PARENT-RED recipe: delete the `synced_entry_is_stale_replay` early return
/// in `upsert_synced_session` (session_import.rs). Leg (b)'s outcome
/// assertion fails (`Applied`, not `RejectedStaleZone`), the stale key is
/// published, and it is fanned out.
#[test]
fn upsert_synced_session_refuses_stale_zone_replay_10612() {
    let mut coordinator = Coordinator::new();
    let mut forwarding = test_forwarding_state_with_fabric();
    forwarding
        .zone_id_to_name
        .insert(TEST_LAN_ZONE_ID, "lan".to_string());
    forwarding
        .zone_id_to_name
        .insert(TEST_WAN_ZONE_ID, "wan".to_string());
    forwarding.zone_set_validated = true;
    coordinator.set_forwarding_for_test(forwarding);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
    );

    // (a) CONTROL — a current-zone import applies: published + fanned out.
    let live = synced_entry_port(1000, 0);
    let live_key = live.key.clone();
    let live_companion = reverse_session_key(&live.key, live.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(live),
        SyncedImportOutcome::Applied,
        "a current-zone import must apply"
    );
    {
        let synced = coordinator.sessions.synced.lock().expect("shared sessions");
        assert!(
            synced.contains_key(&live_key),
            "the admitted forward must be published"
        );
    }

    // (b) SUBJECT — the same shape with a removed zone is refused: not
    // published, not fanned out, and reported with its own reason token.
    let mut stale = synced_entry_port(2000, 0);
    stale.metadata.ingress_zone = 9;
    let stale_key = stale.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(stale),
        SyncedImportOutcome::RejectedStaleZone,
        "a removed-zone replay must be refused before shared publication (#10612)"
    );
    assert_eq!(
        SyncedImportOutcome::RejectedStaleZone.wire_error(),
        Some(format!("{SYNCED_IMPORT_REFUSED_PREFIX}stale-zone")),
        "the refusal must carry a stable wire token"
    );
    {
        let synced = coordinator.sessions.synced.lock().expect("shared sessions");
        assert!(
            !synced.contains_key(&stale_key),
            "a refused stale replay must not be published"
        );
    }
    let pending = commands.lock().expect("commands");
    assert!(
        pending.iter().all(|cmd| cmd.synced_upsert().is_none()),
        "#18792 (P1): synced imports must not eagerly fan out UpsertSynced to worker queues"
    );
    drop(pending);
    {
        let synced = coordinator.sessions.synced.lock().expect("shared sessions");
        assert!(
            synced.contains_key(&live_key),
            "the admitted forward must be published in shared_sessions"
        );
        assert!(
            synced.contains_key(&live_companion),
            "the admitted forward's companion must be published in shared_sessions with it"
        );
    }
}

/// #10612 (N3 mechanism): `remove_shared_session_if` reports Declined — and
/// mutates nothing — when the predicate rejects the live entry. The purge's
/// removal-only counting keys on this return: Declined rows must not bump
/// the fence-drop counter.
#[test]
fn remove_shared_session_if_declined_preserves_live_entry_10612() {
    let fixture = fixture_9714(false);
    let outcome = remove_shared_session_if(
        &fixture.coordinator.sessions.synced,
        &fixture.coordinator.sessions.nat,
        &fixture.coordinator.sessions.forward_wire,
        &fixture.coordinator.sessions.owner_rg_indexes,
        &fixture.forward.key,
        |_| false,
    );
    assert!(
        matches!(outcome, crate::afxdp::shared_ops::SharedRemoval::Declined),
        "a predicate-false removal must report Declined"
    );
    assert!(
        fixture
            .coordinator
            .sessions
            .synced
            .lock()
            .expect("shared sessions")
            .contains_key(&fixture.forward.key),
        "a Declined removal must not mutate the shared maps"
    );
}

/// #10612 (D2-remainder): the coordinator purge bumps the fence-drop counter
/// exactly on actual removals: a present stale entry is removed + counted;
/// a live replacement (Declined) is preserved. (The Declined leg pins
/// preservation, not a zero counter-delta — the global counter is shared
/// with parallel tests; exact Declined-emits-zero was verified firsthand by
/// a serial run. The matches!(Removed) gate itself is read-verified.)
#[test]
fn purge_stale_replay_counts_removals_not_declines_10612() {
    let mut coordinator = Coordinator::new();
    let mut forwarding = test_forwarding_state_with_fabric();
    forwarding
        .zone_id_to_name
        .insert(TEST_LAN_ZONE_ID, "lan".to_string());
    forwarding
        .zone_id_to_name
        .insert(TEST_WAN_ZONE_ID, "wan".to_string());
    forwarding.zone_set_validated = true;
    coordinator.set_forwarding_for_test(forwarding);

    // (a) STALE present -> removed + counted.
    let stale = synced_entry_port(3000, 0);
    let mut stale = stale;
    stale.metadata.ingress_zone = 9;
    stale.metadata.egress_zone = 10;
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &stale,
    );
    let drops_before = crate::afxdp::session_glue::STALE_REPLAY_FENCE_DROPS
        .load(std::sync::atomic::Ordering::Relaxed);
    crate::afxdp::coordinator::purge_stale_replayed_synced_sessions(
        &coordinator,
        std::slice::from_ref(&stale),
    );
    let drops_after = crate::afxdp::session_glue::STALE_REPLAY_FENCE_DROPS
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        drops_after > drops_before,
        "purge of a present stale entry must bump the fence-drop counter"
    );
    assert!(
        !coordinator
            .sessions
            .synced
            .lock()
            .expect("shared")
            .contains_key(&stale.key),
        "a present stale entry must be removed by the purge"
    );

    // (b) LIVE replacement under a stale snapshot entry -> Declined: preserved.
    let live = synced_entry_port(4000, 0);
    let live_key = live.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &live,
    );
    let mut stale_snapshot = live.clone();
    stale_snapshot.metadata.ingress_zone = 9;
    stale_snapshot.metadata.egress_zone = 10;
    crate::afxdp::coordinator::purge_stale_replayed_synced_sessions(
        &coordinator,
        std::slice::from_ref(&stale_snapshot),
    );
    assert!(
        coordinator
            .sessions
            .synced
            .lock()
            .expect("shared")
            .contains_key(&live_key),
        "a Declined live replacement must survive the purge"
    );
}

/// #12086 R1-F2: the forward session is PBR-stamped with `blue`, which has
/// no route to the reply target. Reverse-prewarm must still derive the native
/// reply table and file the session under both owner RGs; otherwise activation
/// of the LAN-side RG never reaches the reverse companion synthesized by the
/// activation consumer.
#[test]
fn pbr_stamped_split_rg_reverse_prewarm_uses_native_table_12086() {
    let mut coordinator = Coordinator::new();
    let mut forwarding = test_forwarding_state_split_rgs();
    let (domain, check) = crate::session::install_table_identity("blue");
    forwarding.install_tables.insert(
        domain,
        crate::afxdp::types::InstallTables {
            v4: Some("blue.inet.0".to_string()),
            v6: None,
            h2: check,
        },
    );
    coordinator.set_forwarding_for_test(forwarding);
    let worker_commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(worker_commands.clone())),
        None,
    );

    let mut decision = test_decision();
    decision.install_table_domain = domain;
    decision.install_table_check = check;
    let mut metadata = test_metadata();
    metadata.fabric_ingress = false;
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: test_key(),
    decision,
    metadata,
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };

    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        filed_under_7209(&coordinator, &entry.key),
        vec![1, 2],
        "PBR target `blue` cannot resolve the reply target; reverse-prewarm \
         must use the native table and file the reply owner RG 2 as well as \
         forward owner RG 1",
    );

    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: false,
                ..HAGroupStatus::default()
            },
        ])
        .expect("seed HA state with the LAN-side owner inactive");
    worker_commands.lock().expect("commands").clear();
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: true,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                ..HAGroupStatus::default()
            },
        ])
        .expect("activate LAN-side RG 2");

    let reverse_key = reverse_session_key(&entry.key, entry.decision.nat);
    let reverse = coordinator
        .sessions
        .synced
        .lock()
        .expect("shared sessions")
        .get(&reverse_key)
        .cloned()
        .expect("activation must synthesize the reverse companion");
    assert!(reverse.metadata.is_reverse);
    assert_eq!(reverse.metadata.owner_rg_id, 2);
    // #18792 (P3): activation synthesizes and publishes the reverse companion
    // in `ShardedSharedSessions` (verified above) without eagerly enqueuing
    // `PrewarmKeys` onto worker queues.
    coordinator.deferred_prewarm.wait_idle_for_test();
    assert!(
        worker_commands
            .lock()
            .expect("commands")
            .iter()
            .all(|command| command.prewarm_keys().is_none() && command.synced_upsert().is_none()),
        "#18792 (P3): activation of RG 2 must not eagerly push PrewarmKeys or UpsertSynced to workers",
    );
}

/// #12086 R2-N1a: a resolved native table, not the base default table,
/// owns the reverse reply path. Reverting this lookup to `None` must lose
/// the reply RG filing when the two tables resolve through different RGs.
#[test]
fn reverse_prewarm_uses_native_table_instead_of_default_12086() {
    let mut coordinator = Coordinator::new();
    let mut forwarding = test_forwarding_state_split_rgs();
    let mut default_route = forwarding.connected_v4[0].clone();
    default_route.ifindex = 12;
    default_route.table = "inet.0".to_string();
    let mut native_route = forwarding.connected_v4[0].clone();
    native_route.ifindex = 6;
    native_route.table = "red.inet.0".to_string();
    forwarding.connected_v4 = vec![default_route, native_route];
    let (domain, check) = crate::session::install_table_identity("red");
    forwarding.install_tables.insert(
        domain,
        crate::afxdp::types::InstallTables {
            v4: Some("red.inet.0".to_string()),
            v6: None,
            h2: check,
        },
    );
    coordinator.set_forwarding_for_test(forwarding);

    let mut key = test_key();
    key.routing_domain = domain;
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    assert!(matches!(
        crate::afxdp::forwarding::native_route_table_for_flow_target(
            &coordinator.forwarding,
            key.routing_domain,
            entry.metadata.ingress_ifindex as i32,
            entry.metadata.ingress_vlan_id,
            None,
            key.src_ip,
        ),
        crate::afxdp::forwarding::NativeRouteTable::Table { table, .. }
            if table == "red.inet.0"
    ));
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        filed_under_7209(&coordinator, &entry.key),
        vec![1, 2],
        "red.inet.0 resolves the reply via RG 2; reverting to the base \
         default table resolves it via RG 1 and drops the distinct filing",
    );
}

/// #12086 R2-N1b: an unresolvable native domain is still a best-effort
/// prewarm candidate in the base default table. Skipping the reply RG on
/// this branch must leave only the forward entry's RG in the index.
#[test]
fn reverse_prewarm_unresolvable_domain_keeps_default_reply_rg_12086() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(test_forwarding_state_split_rgs());

    let mut key = test_key();
    key.routing_domain = 0x00d0_1208;
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
    decision: test_decision(),
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    assert!(matches!(
        crate::afxdp::forwarding::native_route_table_for_flow_target(
            &coordinator.forwarding,
            key.routing_domain,
            entry.metadata.ingress_ifindex as i32,
            entry.metadata.ingress_vlan_id,
            None,
            key.src_ip,
        ),
        crate::afxdp::forwarding::NativeRouteTable::Unresolvable { .. }
    ));
    assert_eq!(
        coordinator.upsert_synced_session(entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        filed_under_7209(&coordinator, &entry.key),
        vec![1, 2],
        "the unresolvable native domain must keep its default-table \
         best-effort reply RG 2 filing rather than skip it",
    );
}

/// #13712 (D16-14): `delete_synced_session_gen_marked` leased the reverse
/// tuple from the PRE-LOCK `candidate_entry` (read before the tuple-gate
/// lease), then derived the reverse key it actually tore down from the
/// UNDER-LOCK `removed_entry`. A concurrent NAT-carrying upsert landing
/// between the candidate read and the removal therefore made the delete
/// tear down a reverse conntrack row it never leased — violating the
/// tuple-gate invariant and racing packet-worker conntrack publishes.
///
/// The hook is the deterministic seam: the initial snapshot finds NOTHING
/// (candidate `None`, so the lease covers the un-NATed reverse), the hook
/// then installs the session WITH a NAT translation, and the under-lock
/// removal removes that incarnation. The delete must refuse with
/// `RefusedGateBusy` (fail-closed, retryable) and remove nothing, exactly
/// as `remove_shared_policy_item` — the guarded twin in the same file —
/// refuses to act on an incarnation other than the one it captured.
#[test]
fn synced_delete_refuses_when_nat_lands_after_candidate_read_13712() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    let worker_a = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let worker_b = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(worker_a.clone())),
        None,
    );
    coordinator.workers.register(
        1,
        WorkerRuntimeRecord::for_test(test_worker_handle(worker_b.clone())),
        None,
    );

    // The session exists only inside the hook: at candidate-read time the
    // shared map is empty, so a pre-lock lease can only name the un-NATed
    // reverse tuple.
    let entry = reserve6600_entry(43712, 53712);
    let key = entry.key.clone();
    let reverse_key = reverse_session_key(&key, entry.decision.nat);
    assert!(
        !coordinator
            .sessions
            .synced
            .lock()
            .expect("synced map")
            .contains_key(&key),
        "FIXTURE: the forward key must start absent, or the candidate read \
         would lease the NATed reverse and the cell proves nothing"
    );

    let domain = coordinator.session_domain().clone();
    let mut reverse = entry.clone();
    reverse.key = reverse_key.clone();
    reverse.origin = SessionOrigin::ReverseFlow;
    reverse.metadata.is_reverse = true;
    domain.set_synced_delete_after_clone_hook_for_test(move |domain, _key| {
        for installed in [&entry, &reverse] {
            crate::afxdp::shared_ops::publish_shared_session(
                &domain.sessions.synced,
                &domain.sessions.nat,
                &domain.sessions.forward_wire,
                &domain.sessions.owner_rg_indexes,
                installed,
            );
        }
    });

    let outcome = domain.delete_synced_session(key.clone(), false);

    let mut violations: Vec<String> = Vec::new();
    if outcome != super::session_import::SyncedDeleteOutcome::RefusedGateBusy {
        violations.push(format!(
            "delete applied to an incarnation whose NATed reverse tuple was \
             never leased; outcome {outcome:?}, expected RefusedGateBusy"
        ));
    }
    let synced = coordinator.sessions.synced.lock().expect("synced map");
    if !synced.contains_key(&key) {
        violations.push(
            "delete removed the shared forward authority under a lease that \
             never covered its reverse tuple"
                .to_string(),
        );
    }
    if !synced.contains_key(&reverse_key) {
        violations.push(
            "delete removed the shared reverse companion whose tuple was \
             never leased"
                .to_string(),
        );
    }
    drop(synced);
    let queued_delete = [&worker_a, &worker_b].iter().any(|queue| {
        queue.lock().expect("commands").iter().any(
            |cmd| matches!(cmd, WorkerCommand::DeleteSynced(k) if *k == key || *k == reverse_key),
        )
    });
    if queued_delete {
        violations.push(
            "delete fanned DeleteSynced to workers for an incarnation it \
             refused to remove"
                .to_string(),
        );
    }
    assert!(
        violations.is_empty(),
        "#13712: {} of 4 properties violated:\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}
// #14084: a zero-worker HA import must not publish an interface-mode
// identity that aliases the firewall's fixed IKE/NAT-T control tuple.
// #13995/#14016 guarded the allocator, but `upsert_synced_session` only
// reserved when a worker was registered; with none, the forbidden
// translated identity (egress:4500 for a flow to P:4500) was published
// forward + reverse and later replayed to workers by bring-up.
#[test]
fn zero_worker_import_refuses_interface_control_tuple_14084() {
    // The forwarding table is exactly empty during stop_inner(false)'s
    // reconcile/quiesce window; no egress address can identify the alias.
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(ForwardingState::default());
    // Deliberately NO worker registered: the zero-worker window.

    let egress = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let remote = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: SessionKey {
        protocol: crate::ip_proto::PROTO_UDP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 101)),
        dst_ip: remote,
        src_port: 5000,
        dst_port: 4500,
        ..test_key()
    },
    decision: SessionDecision {
        resolution: test_resolution(),
        nat: NatDecision {
            rewrite_src: Some(egress),
            rewrite_src_port: Some(4500),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    },
    metadata: test_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: crate::ip_proto::PROTO_UDP,
    tcp_flags: 0,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
    persistent_lease_hold: None,
        source_nat_static: None,
    };
    let key = entry.key.clone();
    let outcome = coordinator.upsert_synced_session(entry);
    assert_eq!(
        outcome,
        super::session_import::SyncedImportOutcome::RejectedReserve,
        "a zero-worker import naming the local NAT-T identity egress:4500 \
         must be refused before publication (#14084)"
    );
    assert!(
        !synced6600_contains(&coordinator, &key),
        "the forbidden forward identity must not be published (#14084)"
    );
    let reverse_key = SessionKey {
        src_ip: remote,
        dst_ip: egress,
        src_port: 4500,
        dst_port: 4500,
        ..key.clone()
    };
    assert!(
        !synced6600_contains(&coordinator, &reverse_key),
        "the synthesized reverse companion P:4500 -> egress:4500 must not \
         be published (#14084)"
    );
    assert_eq!(
        coordinator.synced_import_reserve_refused_total(),
        1,
        "the refusal must be counted as a reserve refusal (#14084)"
    );
    // Restore forwarding and execute the coordinator replay path that feeds
    // late workers. A refused import must leave no entry to replay or install.
    coordinator.set_forwarding_for_test(test_forwarding_state_with_fabric());
    let replay_entries = coordinator.snapshot_shared_session_entries();
    assert!(
        replay_entries.is_empty(),
        "refused forward and reverse authorities must not enter the replay snapshot (#14084)"
    );
    let queues = WorkerCommandQueues::new(BTreeMap::from([(
        0u32,
        Arc::new(crate::afxdp::WorkerCommandQueue::new()),
    )]));
    assert_eq!(
        coordinator.replay_synced_sessions(
            &replay_entries,
            &queues,
            SteeringMap::unshared_for_test(-1),
        ),
        0,
        "restored-forwarding replay must not process the refused tuple (#14084)"
    );
    assert!(
        queues
            .get(&0)
            .expect("worker queue")
            .lock()
            .expect("queue")
            .iter()
            .all(|cmd| !matches!(cmd, WorkerCommand::UpsertSynced(entry)
                if entry.key == key || entry.key == reverse_key)),
        "replay must not queue either forbidden direction for worker installation (#14084)"
    );

    // Control: a non-aliasing interface identity (egress:5000) still imports.
    let ok = SyncedSessionEntry {
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: SessionKey {
            src_port: 5001,
            ..key.clone()
        },
        decision: SessionDecision {
            resolution: test_resolution(),
            nat: NatDecision {
                rewrite_src: Some(egress),
                rewrite_src_port: Some(5000),
                ..NatDecision::default()
            },
            install_table_domain: 0,
            install_table_check: 0,
        },
        ..SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            sibling_last_seen_ns: 0, last_served_ns: 0,
            key: key.clone(),
        decision: test_decision(),
        metadata: test_metadata(),
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: crate::ip_proto::PROTO_UDP,
        tcp_flags: 0,
        generation: 0,
        session_id: 0,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            rev_packets: 0u64,
            fwd_packets: 0,
            pptp_call_ids: 0,
        persistent_lease_hold: None,
            source_nat_static: None,
        }
    };
    let ok_key = ok.key.clone();
    let ok_outcome = coordinator.upsert_synced_session(ok);
    assert!(
        !matches!(
            ok_outcome,
            super::session_import::SyncedImportOutcome::RejectedReserve
        ),
        "a non-aliasing interface identity must not be reserve-refused (#14084)"
    );
    assert!(
        synced6600_contains(&coordinator, &ok_key),
        "a non-aliasing interface identity must still be published (#14084)"
    );
}

/// #14840 limb 1: a synced delete must release the Coordinator steering
/// claim on the REVERSE row, not only on the forward row.
///
/// The import publishes the forward under owner=entry.key and the
/// synthesized reverse under owner=reverse.key (both as Coordinator).
/// Pre-fix, `delete_synced_session_gen_marked` issued exactly one
/// steering delete, keyed on the forward entry, so row(reverse) stayed
/// claimed by Coordinator (Remaining) for the life of the process: the
/// BPF row was never deleted and every later aliased teardown skipped
/// it. The owner-count assertion on `session_map_row(reverse)` after
/// `delete_synced_session` is the decisive check named by the issue.
#[test]
fn synced_delete_releases_coordinator_claim_on_reverse_row_14840() {
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let entry = reserve6600_entry(41440, 51440);
    let key = entry.key.clone();
    let reverse_key = reverse_session_key(&key, entry.decision.nat);
    assert_ne!(reverse_key, key, "fixture must derive a distinct reverse");
    let _ = coordinator.upsert_synced_session(entry);
    // Control: the import claimed the rows as Coordinator. The reverse
    // row carries TWO coordinator claims — one under owner=entry.key
    // (the forward's live rows include its reverse-wire row) and one
    // under owner=reverse.key (the reverse entry's own row).
    assert_eq!(
        coordinator
            .steering_owners
            .owner_count(&crate::afxdp::bpf_map::session_map_row(&key)),
        1,
        "control: import must claim the forward row"
    );
    assert_eq!(
        coordinator
            .steering_owners
            .owner_count(&crate::afxdp::bpf_map::session_map_row(&reverse_key)),
        2,
        "control: import must claim the reverse row under both owners"
    );
    coordinator.delete_synced_session(key.clone(), false);
    assert_eq!(
        coordinator
            .steering_owners
            .owner_count(&crate::afxdp::bpf_map::session_map_row(&key)),
        0,
        "forward coordinator claim must be released by the synced delete"
    );
    assert_eq!(
        coordinator
            .steering_owners
            .owner_count(&crate::afxdp::bpf_map::session_map_row(&reverse_key)),
        0,
        "#14840: reverse coordinator claim must be released by the synced \
         delete (pre-fix it stays Remaining under owner=reverse.key while \
         the delete releases only owner=entry.key)"
    );
}

/// #14840 limb 2a: the policy batch's shared conditional remove must
/// release the Coordinator steering claims (forward + reverse) and the
/// exactly as the synced delete does.
///
/// Pre-fix `remove_shared_policy_item` removed only the shared-map rows:
/// no steering delete, no `delete_dnat_table_entry`, so both coordinator
/// claims survived the batch for the life of the process.
#[test]
fn policy_shared_remove_releases_coordinator_14840() {
    use super::session_import::SyncedDeleteOutcome;
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(reserve6600_forwarding());
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let mut entry = reserve6600_entry(42440, 52440);
    entry.session_id = 0xF14840;
    let key = entry.key.clone();
    let nat = entry.decision.nat;
    let reverse_key = reverse_session_key(&key, nat);
    let mut reverse = entry.clone();
    reverse.key = reverse_key.clone();
    reverse.origin = SessionOrigin::ReverseFlow;
    reverse.metadata.is_reverse = true;
    reverse.session_id = 0xC14840;
    for e in [&entry, &reverse] {
        crate::afxdp::shared_ops::publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            e,
        );
    }
    // Claim both steering rows as Coordinator, as the import does.
    for owner in [&key, &reverse_key] {
        coordinator
            .steering_owners
            .publish_row_for_test(
                &crate::afxdp::bpf_map::session_map_row(owner),
                owner,
                crate::afxdp::bpf_map::SteeringHolder::Coordinator,
                || Ok(()),
            )
            .expect("coordinator pre-claim");
    }
    let outcome = coordinator.session_domain().remove_shared_policy_item(
        &key,
        0xF14840,
        0xC14840,
        Some(&reverse_key),
        false,
    );
    assert!(
        matches!(outcome, SyncedDeleteOutcome::Applied),
        "matched policy remove must apply, got {outcome:?}"
    );
    assert_eq!(
        coordinator
            .steering_owners
            .owner_count(&crate::afxdp::bpf_map::session_map_row(&key)),
        0,
        "#14840: policy remove must release the forward coordinator claim"
    );
    assert_eq!(
        coordinator
            .steering_owners
            .owner_count(&crate::afxdp::bpf_map::session_map_row(&reverse_key)),
        0,
        "#14840: policy remove must release the reverse coordinator claim"
    );
}

/// #14840 limb 2b: deferred-redirect execution must release the
/// Coordinator claim as well as the collecting worker's claim.
///
/// Pre-fix `execute_deferred_redirects` executed each intent only under
/// `SteeringHolder::Worker(intent.worker_id)`, so a coordinator-claimed
/// row (every HA-imported session) stayed Remaining.
#[test]
fn policy_deferred_redirects_release_coordinator_claim_14840() {
    let fixture = fixture_10512_lease(240, 42441, 52441, 0xF81440, 0xC81440);
    let key = fixture.forward.key.clone();
    let lease = crate::afxdp::bpf_map::global_tuple_gate()
        .acquire_lease([key.clone()])
        .expect("test lease on the forward tuple");
    lease.begin_finalizing().expect("test lease finalizes");
    let owners = crate::afxdp::bpf_map::SteeringRowOwners::default();
    let row = crate::afxdp::bpf_map::session_map_row(&key);
    owners
        .publish_row_for_test(
            &row,
            &key,
            crate::afxdp::bpf_map::SteeringHolder::Worker(1),
            || Ok(()),
        )
        .expect("worker pre-claim");
    owners
        .publish_row_for_test(
            &row,
            &key,
            crate::afxdp::bpf_map::SteeringHolder::Coordinator,
            || Ok(()),
        )
        .expect("coordinator pre-claim");
    assert_eq!(
        owners.owner_count(&row),
        2,
        "fixture: worker + coordinator claims"
    );
    let map = crate::afxdp::bpf_map::SteeringMap {
        fd: crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD,
        owners: &owners,
        holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
    };
    let intent = crate::afxdp::DeferredRedirectDelete {
        key: key.clone(),
        decision: fixture.forward.decision.clone(),
        metadata: fixture.forward.metadata.clone(),
        origin: fixture.forward.origin,
        worker_id: 1,
    };
    crate::afxdp::bpf_map::clear_session_map_writes();
    let ok = crate::afxdp::SessionDomain::execute_deferred_redirects(map, &lease, &[intent]);
    assert!(ok, "covered intent must execute cleanly");
    assert_eq!(
        owners.held_row_count(&key, 1),
        0,
        "execution must still retire the collecting worker's claim"
    );
    assert_eq!(
        owners.owner_count(&row),
        0,
        "#14840: execution must also retire the coordinator claim \
         (pre-fix only the worker holder was executed, leaving it Remaining)"
    );
}

#[test]
fn kick_export_refused_worker_fails_fast_15950() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    {
        let mut q = commands.lock().unwrap();
        for _ in 0..crate::afxdp::worker_queue::MAX_PENDING_WORKER_COMMANDS {
            assert!(crate::afxdp::worker_queue::push_bounded(
                &mut q,
                WorkerCommand::DeleteSynced(test_key())
            ));
        }
    }
    let handle = test_worker_handle(commands.clone());
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);
    let err = coordinator
        .kick_owner_rg_export_unpaged(&[1], 0)
        .err()
        .expect("full queue must fail fast, not open a 15s window");
    assert!(err.contains("refused"), "{err}");
    // no window opened: a fresh kick with drained queue would work — assert busy check is not stuck by checking error is refused not busy on retry after drain
    commands.lock().unwrap().clear();
    let wait = coordinator
        .kick_owner_rg_export_unpaged(&[1], 0)
        .expect("retry after drain must kick");
    // ack it
    let _ = wait;
}

/// #17138: the `SyncedDeleteOutcome` contract table is the single source of
/// truth for (shared removed / Go keeps rows / mirror delete failed) per
/// variant. This guard enumerates `SyncedDeleteOutcome::ALL`, so adding a
/// variant without a table row — or flipping a predicate without updating
/// the row — fails here instead of silently diverging from the doc table
/// in `session_import.rs` and from the handler's wire mapping.
#[test]
fn synced_delete_outcome_contract_table_17138() {
    use super::session_import::SyncedDeleteOutcome;

    // (variant, shared_removed, keeps_caller_rows, mirror_delete_failed)
    let expected: [(SyncedDeleteOutcome, bool, bool, bool); 9] = [
        (SyncedDeleteOutcome::Applied, true, false, false),
        (SyncedDeleteOutcome::RefusedLocalOwned, false, true, false),
        (
            SyncedDeleteOutcome::RefusedConcurrentLocalOwned,
            false,
            true,
            false,
        ),
        (
            SyncedDeleteOutcome::RefusedStaleGeneration,
            false,
            false,
            false,
        ),
        (SyncedDeleteOutcome::RefusedGateBusy, false, true, false),
        (SyncedDeleteOutcome::RefusedMirrorDelete, true, true, true),
        (SyncedDeleteOutcome::RefusedIdentity, false, true, false),
        (SyncedDeleteOutcome::StaleForward, false, false, false),
        (SyncedDeleteOutcome::PartialCompanion, true, false, false),
    ];
    assert_eq!(
        SyncedDeleteOutcome::ALL.len(),
        expected.len(),
        "a SyncedDeleteOutcome variant was added without a contract-table row (#17138)"
    );
    for (variant, shared_removed, keeps_rows, mirror_failed) in expected {
        assert!(
            SyncedDeleteOutcome::ALL.contains(&variant),
            "{variant:?} missing from SyncedDeleteOutcome::ALL (#17138)"
        );
        assert_eq!(
            variant.shared_removed(),
            shared_removed,
            "{variant:?}: shared_removed disagrees with the contract table (#17138)"
        );
        assert_eq!(
            variant.keeps_caller_rows(),
            keeps_rows,
            "{variant:?}: keeps_caller_rows disagrees with the contract table (#17138)"
        );
        assert_eq!(
            variant.mirror_delete_failed(),
            mirror_failed,
            "{variant:?}: mirror_delete_failed disagrees with the contract table (#17138)"
        );
    }
    // Reverse direction: every element of ALL must have an expected row.
    // The length + membership checks above cannot catch a variant that is
    // added to ALL (bumping its length in step) without a contract row —
    // the two hand-maintained lists would grow together and stay equal —
    // nor a duplicate row masking a missing one.
    for variant in SyncedDeleteOutcome::ALL {
        assert!(
            expected.iter().any(|(row, ..)| *row == variant),
            "{variant:?} is in SyncedDeleteOutcome::ALL without a contract-table row (#17138)"
        );
    }
}

// ---------------------------------------------------------------------------
// #18752: an abandoned window used to block every fresh kick BUSY until its
// 60 s idle expiry, which stranded the HA cold prime after a peer reboot.
// ---------------------------------------------------------------------------

#[test]
fn owner_rg_export_abandon_unblocks_the_next_fresh_kick_18752() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);
    let (wait, _export_buffer) = open_capped_window_17127(&coordinator, &commands);
    let (incarnation, sequence) = wait.token();

    // Premise: the stuck state. The client gave up after page 1, and a fresh
    // kick (the cold-prime re-drive) is refused BUSY.
    let err = coordinator
        .kick_owner_rg_export_unpaged(&[1], 3)
        .err()
        .expect("fresh kick while the abandoned window is open must be BUSY");
    assert!(err.contains("busy"), "{err}");

    let cleared = coordinator
        .abandon_owner_rg_export(
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            incarnation,
            sequence,
            0,
        )
        .expect("abandon with the window's own token");
    assert!(cleared, "the abandon must clear the window it names");
    coordinator
        .kick_owner_rg_export_unpaged(&[1], 3)
        .expect("fresh kick after the abandon must proceed");
}

#[test]
fn owner_rg_export_abandon_with_a_stale_token_leaves_the_window_open_18752() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);
    let (wait, export_buffer) = open_capped_window_17127(&coordinator, &commands);
    let seq_before = coordinator.sessions.export_seq.load(Ordering::Relaxed);
    let (incarnation, sequence) = wait.token();

    for (bad_incarnation, bad_sequence) in
        [(incarnation + 1, sequence), (incarnation, sequence + 1)]
    {
        let cleared = coordinator
            .abandon_owner_rg_export(
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                bad_incarnation,
                bad_sequence,
                0,
            )
            .expect("a well-formed token naming another window is not an error");
        assert!(
            !cleared,
            "({bad_incarnation},{bad_sequence}) does not name the open window ({incarnation},{sequence})"
        );
    }
    for (version, inc, seq) in [
        (
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION + 1,
            incarnation,
            sequence,
        ),
        (
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            sequence,
        ),
        (
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            incarnation,
            0,
        ),
    ] {
        assert!(
            coordinator
                .abandon_owner_rg_export(version, inc, seq, 0)
                .is_err(),
            "malformed abandon ({version},{inc},{seq}) must be refused"
        );
    }
    // A client window id that names no open window is not the open one.
    assert!(
        !coordinator
            .abandon_owner_rg_export(
                crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
                0,
                0,
                0x5eed
            )
            .expect("a well-formed client id naming no window is not an error"),
        "the fixture window was opened without a client id"
    );
    assert_window_untouched_17127(&coordinator, seq_before, wait.token(), &export_buffer);
}

/// #18752 (review, lost page 1): the client chose `client_window` before it
/// sent the kick, so it can close the window even when page 1's response —
/// and with it the helper's token — never reached it. The cell opens the
/// window and never collects page 1 at all.
#[test]
fn owner_rg_export_abandon_by_client_window_when_page1_was_lost_18752() {
    let mut coordinator = Coordinator::new();
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let handle = test_worker_handle(commands.clone());
    coordinator
        .workers
        .register(0, WorkerRuntimeRecord::for_test(handle), None);
    let _lost = coordinator
        .kick_owner_rg_export_v2_client(
            &[1],
            3,
            false,
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
            0xc11e47,
        )
        .expect("kick page 1");
    let err = coordinator
        .kick_owner_rg_export_unpaged(&[1], 3)
        .err()
        .expect("premise: the unanswered window blocks a fresh kick");
    assert!(err.contains("busy"), "{err}");

    let wrong = coordinator
        .abandon_owner_rg_export(
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
            0xc11e48,
        )
        .expect("well-formed");
    assert!(!wrong, "another client id must not close this window");
    assert!(
        coordinator.kick_owner_rg_export_unpaged(&[1], 3).is_err(),
        "the window must still be open after a non-matching abandon"
    );

    let cleared = coordinator
        .abandon_owner_rg_export(
            crate::protocol::SESSION_EXPORT_PAGING_PROTOCOL_VERSION,
            0,
            0,
            0xc11e47,
        )
        .expect("abandon by client window");
    assert!(
        cleared,
        "the client's own id must close the window it opened"
    );
    coordinator
        .kick_owner_rg_export_unpaged(&[1], 3)
        .expect("fresh kick after the abandon must proceed");
}

// #19147: coordinator steering claims released on every shared removal.
#[path = "coordinator_claim_release_19147_tests.rs"]
mod coordinator_claim_release_19147;

// #18641 step 1: one steering write per forward per activation. A child
// module, so it shares this file's private fixtures.
#[path = "ha_activation_steering_18641_tests.rs"]
mod activation_steering_18641;
// #18641: the activation prewarm against a concurrent delete (resurrection).
// A child module, so it shares this file's private fixtures.
#[path = "ha_prewarm_resurrection_18641_tests.rs"]
mod prewarm_resurrection_18641;
// #19145: the activation cost bench (ignored; run in release).
#[path = "ha_activation_cost_bench_19145_tests.rs"]
mod activation_cost_bench_19145;
// #18641 step 2 (B1): deferred key-based prewarm, epoch fence, resurrection
// prevention, and install parity.
#[path = "prewarm_b1_18641_tests.rs"]
mod session_prewarm_b1_18641;
