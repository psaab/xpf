//! #18641 step 2 (B1): deferred key-based RG-activation prewarm.
//!
//! Hermetic cells pinning every B1 contract from `docs/log/18641.md` and
//! `DESIGN.md`:
//! - **At reply:** zero per-entry `UpsertSynced` (and zero deferred
//!   `PrewarmKeys`) queued; `RefreshOwnerRGS`, steering rows (S republish +
//!   R-only forwards + reverses), and shared reverse rows ARE present.
//! - **Epoch fence:** demote between reply and job -> zero `SharedPromote` or
//!   replica install follows `DemoteOwnerRGS` on any worker; epoch check MUST
//!   happen INSIDE each worker's queue lock (kills the outside-lock mutant);
//!   worker handler also re-checks epoch + live `rg_runtime` (defense in depth).
//! - **Resurrection prevention:** session deleted after reply, before worker
//!   applies `PrewarmKeys` -> worker table does NOT hold it (kills the
//!   no-absent-key-skip mutant).
//! - **B1 install parity:** `SharedPromote` (#15950 + #19030), peer-synced
//!   `SyncImport`, stale-zone (#10612), local-row clobber guard (#10582), and
//!   "replica materialized first, then deferred `SharedPromote` arrives"
//!   (#19063) all match today's prewarm install semantics.
//! - **Overlapping FIFO + bounded drain:** RG2 activating while RG1's job is
//!   queued runs FIFO without aborting RG1, and worker drain respects
//!   `WORKER_COMMAND_DRAIN_BUDGET` across chunked `PrewarmKeys` batches.

use super::*;
use crate::afxdp::bpf_map::{
    RECORDER_ONLY_MAP_FD, clear_session_map_writes, session_map_writes,
};

fn steering_row_present(key: &SessionKey) -> bool {
    session_map_writes()
        .iter()
        .rev()
        .find(|record| &record.key == key)
        .is_some_and(|record| record.value.is_some())
}

fn make_split_rg_coordinator(
    worker_count: u32,
) -> (Coordinator, Vec<Arc<crate::afxdp::WorkerCommandQueue>>) {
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
    let mut queues = Vec::with_capacity(worker_count as usize);
    for id in 0..worker_count {
        let q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        coordinator.workers.register(
            id,
            WorkerRuntimeRecord::for_test(test_worker_handle(Arc::clone(&q))),
            None,
        );
        queues.push(q);
    }
    (coordinator, queues)
}

fn set_ha(coordinator: &Coordinator, rg1_active: bool, rg2_active: bool) {
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: rg1_active,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: rg2_active,
                ..HAGroupStatus::default()
            },
        ])
        .expect("update_ha_state");
}

/// #18792 (P3): `update_ha_state` no longer eagerly enqueues `DeferredPrewarmJob`
/// onto `coordinator.deferred_prewarm`. Unit cells in this file that explicitly
/// pin `DeferredPrewarmExecutor` + `WorkerCommand::PrewarmKeys` invariants call
/// this helper to collect the activated RG(s)' deferred keys and enqueue them
/// onto `coordinator.deferred_prewarm` directly.
fn enqueue_deferred_prewarm_for_test(coordinator: &Coordinator, activated_rgs: &[i32]) {
    let worker_records = coordinator.workers.records();
    let workers: Vec<crate::afxdp::shared_ops::DeferredPrewarmWorker> = worker_records
        .values()
        .map(|rec| crate::afxdp::shared_ops::DeferredPrewarmWorker {
            commands: Arc::clone(&rec.handle.commands),
            runtime_atomics: Some(Arc::clone(&rec.handle.runtime_atomics)),
        })
        .collect();
    if workers.is_empty() {
        return;
    }
    let current = coordinator.ha.rg_runtime.load_full();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    for &rg_id in activated_rgs {
        let single_rg = [rg_id];
        let outcome = crate::afxdp::shared_ops::prewarm_reverse_synced_sessions_in_request(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            workers.len(),
            SteeringMap::unshared_for_test(-1),
            &coordinator.forwarding,
            current.as_ref(),
            coordinator.dynamic_neighbors_ref(),
            &coordinator.rg_epochs,
            &single_rg,
            now_secs,
        );
        if outcome.deferred_keys.is_empty() {
            continue;
        }
        let slot = if rg_id > 0 && (rg_id as usize) < crate::afxdp::MAX_RG_EPOCHS {
            rg_id as usize
        } else {
            0
        };
        let ep = coordinator.rg_epochs[slot].load(Ordering::Acquire);
        let context = Arc::new(crate::afxdp::types::PrewarmBatchContext {
            activated_rgs: vec![rg_id],
            activated_epochs: vec![(rg_id, ep)],
            rg_epochs: crate::afxdp::types::RgEpochsHandle(Arc::clone(&coordinator.rg_epochs)),
            rg_runtime: crate::afxdp::types::HaRuntimeHandle(Arc::clone(
                &coordinator.ha.rg_runtime,
            )),
            shared: crate::afxdp::types::SharedSessionsHandle(Arc::clone(
                &coordinator.sessions.synced,
            )),
            unowned_local_authority: crate::afxdp::types::UnownedLocalAuthorityHandle(Arc::clone(
                &coordinator.sessions.owner_rg_indexes.unowned_local_authority,
            )),
            live_served_clocks: crate::afxdp::types::LiveServedRegistryHandle(Arc::clone(
                &coordinator.sessions.owner_rg_indexes.live_served_clocks,
            )),
        });
        coordinator
            .deferred_prewarm
            .enqueue(crate::afxdp::ha::deferred_prewarm::DeferredPrewarmJob {
                activated_rgs: vec![rg_id],
                deferred_keys: outcome.deferred_keys,
                workers: workers.clone(),
                context,
            });
    }
}

fn drain_worker(
    coordinator: &Coordinator,
    queue: &Arc<crate::afxdp::WorkerCommandQueue>,
    worker_id: u32,
    sessions: &mut SessionTable,
) {
    let ha_state = coordinator.ha.rg_runtime.load_full();
    let mut scratch = VecDeque::new();
    for _ in 0..128 {
        if queue.lock().expect("queue").is_empty() {
            break;
        }
        let _ = apply_worker_commands(
            queue,
            sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &coordinator.forwarding,
            &ha_state,
            coordinator.dynamic_neighbors_ref(),
            worker_id,
            &mut scratch,
        );
    }
    assert!(
        queue.lock().expect("queue").is_empty(),
        "worker {worker_id} queue must drain completely"
    );
}

/// #18641 (B1) At-reply contract:
/// - ZERO per-entry `UpsertSynced` (and zero `PrewarmKeys` yet while the
///   background FIFO executor is paused) are queued at `update_ha_state` reply.
/// - `RefreshOwnerRGS`, steering rows (S republish + R-only split-RG forwards
///   + reverses), and shared reverse rows ARE present at reply.
/// - Kills the "reverse deferred with forwards" mutant.
#[test]
fn b1_at_reply_queues_zero_upserts_and_preserves_in_request_steering_and_reverses_18641() {
    // Shape 1: RG1 (forward owner, in S) activates while RG2 is already active.
    {
        let (coordinator, queues) = make_split_rg_coordinator(2);
        set_ha(&coordinator, false, true);
        let entry = synced_entry_port(53_101, 1);
        let forward = entry.key.clone();
        let reverse = reverse_session_key(&entry.key, entry.decision.nat);
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        for q in &queues {
            q.lock().expect("q").clear();
        }
        clear_session_map_writes();

        coordinator.deferred_prewarm.pause_for_test();
        set_ha(&coordinator, true, true);

        // AT REPLY: shared reverse + both steering rows (S republish + reverse) exist.
        assert!(
            coordinator.synced_session_contains(&reverse),
            "at reply: synthesized shared reverse must already be published in-request"
        );
        assert!(
            steering_row_present(&forward),
            "at reply: S-forward steering row must already be published via republish"
        );
        assert!(
            steering_row_present(&reverse),
            "at reply: reverse steering row must already be published in-request"
        );
        for (idx, q) in queues.iter().enumerate() {
            let cmds = q.lock().expect("q");
            assert_eq!(
                cmds.len(),
                1,
                "at reply: worker {idx} must have only RefreshOwnerRGS queued, found {cmds:?}"
            );
            assert!(matches!(
                cmds.front(),
                Some(WorkerCommand::RefreshOwnerRGS { owner_rgs }) if owner_rgs == &vec![1]
            ));
            assert!(
                cmds.iter().all(|c| c.synced_upsert().is_none() && c.prewarm_keys().is_none()),
                "at reply: zero per-entry UpsertSynced or PrewarmKeys may be queued synchronously"
            );
        }

        // #18792 (P3): activation queues ZERO PrewarmKeys and ZERO UpsertSynced
        // even after `wait_idle_for_test()`; workers materialize lazily on packet hit.
        coordinator.deferred_prewarm.resume_for_test();
        coordinator.deferred_prewarm.wait_idle_for_test();
        for (idx, q) in queues.iter().enumerate() {
            assert!(
                q.lock()
                    .expect("q")
                    .iter()
                    .all(|c| c.synced_upsert().is_none() && c.prewarm_keys().is_none()),
                "#18792 (P3): activation must push zero UpsertSynced and zero PrewarmKeys to worker {idx}"
            );
            let mut table = SessionTable::new();
            drain_worker(&coordinator, q, idx as u32, &mut table);
            assert!(
                table.entry_with_origin(&forward).is_none()
                    && table.entry_with_origin(&reverse).is_none(),
                "worker {idx} must remain empty until lazy first-packet materialization"
            );
        }
    }

    // Shape 2: R-only split-RG forward (owner RG1 stays inactive; reverse RG2 activates).
    {
        let (coordinator, queues) = make_split_rg_coordinator(1);
        set_ha(&coordinator, false, false);
        let entry = synced_entry_port(53_102, 1);
        let forward = entry.key.clone();
        let reverse = reverse_session_key(&entry.key, entry.decision.nat);
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        queues[0].lock().expect("q").clear();
        clear_session_map_writes();

        coordinator.deferred_prewarm.pause_for_test();
        set_ha(&coordinator, false, true);

        assert!(
            coordinator.synced_session_contains(&reverse),
            "at reply (split-RG): shared reverse must be published in-request"
        );
        assert!(
            steering_row_present(&forward),
            "at reply (split-RG): R-only forward steering row must be published in-request"
        );
        assert!(
            steering_row_present(&reverse),
            "at reply (split-RG): reverse steering row must be published in-request"
        );
        assert_eq!(
            queues[0].lock().expect("q").len(),
            1,
            "at reply (split-RG): only RefreshOwnerRGS queued before deferred job runs"
        );

        coordinator.deferred_prewarm.resume_for_test();
        coordinator.deferred_prewarm.wait_idle_for_test();
    }
}

/// #18641 (B1) Epoch fence: demote between reply and background job aborts the
/// job so zero `SharedPromote` or replica install follows `DemoteOwnerRGS` on
/// any worker.
#[test]
fn b1_epoch_fence_demote_between_reply_and_job_prevents_install_after_demote_18641() {
    let (coordinator, queues) = make_split_rg_coordinator(2);
    set_ha(&coordinator, false, true);

    // Seed both a SharedPromote forward and a SyncImport forward on RG1.
    let mut promote_entry = synced_entry_port(53_110, 1);
    promote_entry.origin = SessionOrigin::SharedPromote;
    promote_entry.session_id = 0x18641_01;
    let promote_key = promote_entry.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &promote_entry,
    );

    let peer_entry = synced_entry_port(53_111, 1);
    let peer_key = peer_entry.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(peer_entry),
        SyncedImportOutcome::Applied
    );
    for q in &queues {
        q.lock().expect("q").clear();
    }

    // Activate RG1 while deferred executor is paused, then demote RG1 BEFORE
    // the deferred job starts.
    coordinator.deferred_prewarm.pause_for_test();
    set_ha(&coordinator, true, true);
    enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
    set_ha(&coordinator, false, true);

    coordinator.deferred_prewarm.resume_for_test();
    coordinator.deferred_prewarm.wait_idle_for_test();

    for (idx, q) in queues.iter().enumerate() {
        let cmds = q.lock().expect("q");
        let demote_pos = cmds
            .iter()
            .position(|c| matches!(c, WorkerCommand::DemoteOwnerRGS { owner_rgs } if owner_rgs.contains(&1)))
            .expect("FIXTURE: DemoteOwnerRGS(1) must be queued on every worker");
        assert!(
            cmds.iter()
                .skip(demote_pos + 1)
                .all(|c| c.prewarm_keys().is_none() && c.synced_upsert().is_none()),
            "worker {idx}: zero PrewarmKeys or UpsertSynced may follow DemoteOwnerRGS(1)"
        );
        drop(cmds);

        let mut table = SessionTable::new();
        drain_worker(&coordinator, q, idx as u32, &mut table);
        assert!(
            table.entry_with_origin(&promote_key).is_none(),
            "worker {idx}: aborted deferred prewarm must not install SharedPromote after demote"
        );
        assert!(
            table.entry_with_origin(&peer_key).is_none(),
            "worker {idx}: aborted deferred prewarm must not install replica after demote"
        );
    }
}

/// #18641 (B1) Epoch fence lock-ordering pin (KILLS the outside-lock mutant):
/// Holds worker 0's queue lock across the background job's wake-up, bumps
/// `rg_epochs[1]` and pushes `DemoteOwnerRGS` while holding that lock, then
/// unlocks. If the epoch check ran BEFORE acquiring the worker queue lock, the
/// background thread would already have passed the check and would push
/// `PrewarmKeys` AFTER `DemoteOwnerRGS`. Also pins worker-side defense in
/// depth (`rg_epochs` + `rg_runtime`).
#[test]
fn b1_epoch_fence_checks_epoch_inside_worker_queue_lock_18641() {
    let (coordinator, queues) = make_split_rg_coordinator(1);
    set_ha(&coordinator, false, true);

    let mut entry = synced_entry_port(53_112, 1);
    entry.origin = SessionOrigin::SharedPromote;
    entry.session_id = 0x18641_02;
    let key = entry.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &entry,
    );
    queues[0].lock().expect("q").clear();

    let hook_entered = Arc::new(AtomicBool::new(false));
    let hook_flag = Arc::clone(&hook_entered);
    coordinator
        .deferred_prewarm
        .set_before_lock_hook_for_test(move |_chunk_idx, _worker_idx| {
            hook_flag.store(true, Ordering::Release);
        });

    coordinator.deferred_prewarm.pause_for_test();
    set_ha(&coordinator, true, true);
    enqueue_deferred_prewarm_for_test(&coordinator, &[1]);

    // Hold W0's command queue lock BEFORE resuming the executor so the
    // background thread parks at `lock_recover(&worker.commands)`.
    {
        let mut q_guard = queues[0].lock().expect("hold worker queue lock");
        coordinator.deferred_prewarm.resume_for_test();
        while !hook_entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // Give the executor thread time to advance past any pre-lock code and
        // block inside `worker.commands.lock()`.
        std::thread::sleep(std::time::Duration::from_millis(10));
        // Simulate demote linearizing on W0's queue lock: bump epoch + push Demote.
        coordinator.rg_epochs[1].fetch_add(1, Ordering::Release);
        q_guard.push_back(WorkerCommand::DemoteOwnerRGS { owner_rgs: vec![1] });
    }

    coordinator.deferred_prewarm.wait_idle_for_test();
    coordinator.deferred_prewarm.clear_before_lock_hook_for_test();

    let cmds = queues[0].lock().expect("q");
    let demote_pos = cmds
        .iter()
        .position(|c| matches!(c, WorkerCommand::DemoteOwnerRGS { owner_rgs } if owner_rgs == &vec![1]))
        .expect("FIXTURE: DemoteOwnerRGS(1) must be present");
    assert!(
        cmds.iter().skip(demote_pos + 1).all(|c| c.prewarm_keys().is_none()),
        "FAIL-ON-REVERT (outside-lock mutant): PrewarmKeys was pushed AFTER DemoteOwnerRGS(1); \
         rg_epochs must be re-read INSIDE each worker's queue lock"
    );
    drop(cmds);

    // Defense-in-depth worker check: even if a PrewarmKeys batch was already
    // queued BEFORE a demote moved rg_epochs / rg_runtime, the worker handler
    // re-checks both and skips installing.
    let (coord2, queues2) = make_split_rg_coordinator(1);
    set_ha(&coord2, false, true);
    publish_shared_session(
        &coord2.sessions.synced,
        &coord2.sessions.nat,
        &coord2.sessions.forward_wire,
        &coord2.sessions.owner_rg_indexes,
        &entry,
    );
    queues2[0].lock().expect("q").clear();
    set_ha(&coord2, true, true);
    enqueue_deferred_prewarm_for_test(&coord2, &[1]);
    coord2.deferred_prewarm.wait_idle_for_test();
    // PrewarmKeys is now queued on W0. Demote RG1 BEFORE W0 drains it, and
    // isolate ONLY the PrewarmKeys command so DemoteOwnerRGS cannot mask a
    // failed worker fence check.
    set_ha(&coord2, false, true);
    queues2[0]
        .lock()
        .expect("q")
        .retain(|c| c.prewarm_keys().is_some());
    assert!(
        !queues2[0].lock().expect("q").is_empty(),
        "FIXTURE: PrewarmKeys must still be queued for worker defense-in-depth check"
    );
    let mut table = SessionTable::new();
    drain_worker(&coord2, &queues2[0], 0, &mut table);
    assert!(
        table.entry_with_origin(&key).is_none(),
        "worker handler defense-in-depth must skip PrewarmKeys once RG1 demoted"
    );
}

/// #18641 (B1) Resurrection prevention (KILLS the no-absent-key-skip mutant):
/// Deleting a session after `SetRGActive` reply and before the worker applies
/// `PrewarmKeys` leaves the worker table without forward or reverse.
#[test]
fn b1_resurrection_prevented_when_session_deleted_after_reply_before_worker_apply_18641() {
    // Window A: delete after reply while executor is paused (DeleteSynced is
    // queued AHEAD of PrewarmKeys; only PrewarmKeys reading CURRENT shared map
    // prevents resurrection).
    {
        let (coordinator, queues) = make_split_rg_coordinator(1);
        set_ha(&coordinator, false, true);
        let entry = synced_entry_port(53_120, 1);
        let forward = entry.key.clone();
        let reverse = reverse_session_key(&entry.key, entry.decision.nat);
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        queues[0].lock().expect("q").clear();

        coordinator.deferred_prewarm.pause_for_test();
        set_ha(&coordinator, true, true);
        enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
        assert_eq!(
            coordinator
                .session_domain()
                .delete_synced(forward.clone(), SyncedDeleteMode::PEER, false),
            SyncedDeleteOutcome::Applied
        );
        coordinator.deferred_prewarm.resume_for_test();
        coordinator.deferred_prewarm.wait_idle_for_test();

        let mut table = SessionTable::new();
        drain_worker(&coordinator, &queues[0], 0, &mut table);
        assert!(
            table.entry_with_origin(&forward).is_none(),
            "Window A: worker must not resurrect forward deleted after reply"
        );
        assert!(
            table.entry_with_origin(&reverse).is_none(),
            "Window A: worker must not resurrect reverse deleted after reply"
        );
    }

    // Window B: PrewarmKeys is ALREADY queued on worker, then session is
    // removed from shared_sessions, then worker applies PrewarmKeys ALONE
    // (without any trailing DeleteSynced to mask resurrection).
    {
        let (coordinator, queues) = make_split_rg_coordinator(1);
        set_ha(&coordinator, false, true);
        let entry = synced_entry_port(53_121, 1);
        let forward = entry.key.clone();
        let reverse = reverse_session_key(&entry.key, entry.decision.nat);
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
        queues[0].lock().expect("q").clear();

        set_ha(&coordinator, true, true);
        enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
        coordinator.deferred_prewarm.wait_idle_for_test();

        // Remove both halves from shared_sessions and keep ONLY PrewarmKeys in
        // the queue to pin the absent-key skip directly.
        {
            let mut shared = (coordinator.sessions.synced).lock_recover_for_test();
            shared.remove(&forward);
            shared.remove(&reverse);
        }
        queues[0]
            .lock()
            .expect("q")
            .retain(|c| c.prewarm_keys().is_some());
        assert!(
            !queues[0].lock().expect("q").is_empty(),
            "FIXTURE: PrewarmKeys must be queued"
        );

        let mut table = SessionTable::new();
        drain_worker(&coordinator, &queues[0], 0, &mut table);
        assert!(
            table.entry_with_origin(&forward).is_none(),
            "Window B: PrewarmKeys must skip absent forward key"
        );
        assert!(
            table.entry_with_origin(&reverse).is_none(),
            "Window B: PrewarmKeys must skip absent reverse key"
        );
    }
}

/// #18641 (B1) Install parity:
/// 1. `SharedPromote` stays `SharedPromote` (#15950) and clears #19030
///    `unowned_local_authority`.
/// 2. Peer-synced `SyncImport` installs identically to `UpsertSynced`.
/// 3. Stale-zone row (#10612) is fenced on worker apply, bumping
///    `STALE_REPLAY_FENCE_DROPS` and populating `stale_replay_dropped_keys`.
/// 4. "Replica materialized first, then deferred `SharedPromote` arrives"
///    (#19063) matches today's `UpsertSynced(SharedPromote)` install verbatim.
/// 5. Live local authority row (`ForwardFlow`) is NOT clobbered by a deferred
///    peer-synced key (#10582).
#[test]
fn b1_install_parity_shared_promote_peer_synced_stale_zone_and_materialized_first_18641() {
    let (mut coordinator, queues) = make_split_rg_coordinator(1);
    set_ha(&coordinator, false, true);

    // 1. SharedPromote row + unowned_local_authority mark (#15950 + #19030).
    let mut promote = synced_entry_port(53_130, 1);
    promote.origin = SessionOrigin::SharedPromote;
    promote.session_id = 0x18641_10;
    promote.metadata.fabric_ingress = false;
    let promote_key = promote.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &promote,
    );
    {
        let _shared = (coordinator.sessions.synced).lock_recover_for_test();
        coordinator
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .mark_key_under_shared_lock(&promote_key);
    }

    // 2. Peer-synced SyncImport row.
    let mut peer = synced_entry_port(53_131, 1);
    peer.session_id = 0x18641_11;
    let peer_key = peer.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(peer.clone()),
        SyncedImportOutcome::Applied
    );

    // 3. Row for #10582 local-clobber guard.
    let mut clobber_peer = synced_entry_port(53_132, 1);
    clobber_peer.session_id = 0x18641_12;
    let clobber_key = clobber_peer.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(clobber_peer),
        SyncedImportOutcome::Applied
    );

    queues[0].lock().expect("q").clear();
    set_ha(&coordinator, true, true);
    enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
    coordinator.deferred_prewarm.wait_idle_for_test();

    // Clone the exact deferred PrewarmKeys for worker B (reference comparison
    // for case 4: materialized replica first, then SharedPromote arrives).
    let mut worker_a = SessionTable::new();
    let mut worker_b = SessionTable::new();
    let ha_state = coordinator.ha.rg_runtime.load_full();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;

    // Seed Case 4 on BOTH worker_a and worker_b: a packet in the deferred
    // window materialized the SharedPromote row as a WorkerLocalImport replica
    // BEFORE the deferred prewarm arrived.
    let replica_first = synced_replica_entry(&promote);
    assert_eq!(replica_first.origin, SessionOrigin::WorkerLocalImport);
    for table in [&mut worker_a, &mut worker_b] {
        let q = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([WorkerCommand::UpsertSynced(
            replica_first.clone(),
        )])));
        let _ = apply_worker_commands(
            &q,
            table,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &coordinator.forwarding,
            &ha_state,
            coordinator.dynamic_neighbors_ref(),
            0,
            &mut VecDeque::new(),
        );
        assert_eq!(
            table.entry_with_origin(&promote_key).map(|(_, _, o)| o),
            Some(SessionOrigin::WorkerLocalImport),
            "FIXTURE: pre-materialized replica must start as WorkerLocalImport"
        );
    }

    // Seed Case 5 on worker_a: live local ForwardFlow row at clobber_key.
    assert!(worker_a.install_with_protocol_with_origin(
        clobber_key.clone(),
        test_decision(),
        test_metadata(),
        SessionOrigin::ForwardFlow,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    // Apply B1 deferred PrewarmKeys on worker_a.
    drain_worker(&coordinator, &queues[0], 0, &mut worker_a);

    // Apply reference today's UpsertSynced(SharedPromote) + UpsertSynced(peer)
    // on worker_b.
    let ref_q = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([
        WorkerCommand::UpsertSynced(promote.clone()),
        WorkerCommand::UpsertSynced(synced_replica_entry(&peer)),
    ])));
    let _ = apply_worker_commands(
        &ref_q,
        &mut worker_b,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coordinator.forwarding,
        &ha_state,
        coordinator.dynamic_neighbors_ref(),
        0,
        &mut VecDeque::new(),
    );

    // Assert Case 1 & Case 4 parity (SharedPromote over pre-materialized replica):
    let (dec_a, meta_a, orig_a) = worker_a
        .entry_with_origin(&promote_key)
        .expect("worker_a must hold SharedPromote");
    let (dec_b, meta_b, orig_b) = worker_b
        .entry_with_origin(&promote_key)
        .expect("worker_b must hold SharedPromote");
    assert_eq!(orig_a, SessionOrigin::SharedPromote);
    assert_eq!((dec_a, meta_a.owner_rg_id, orig_a), (dec_b, meta_b.owner_rg_id, orig_b));
    assert_eq!(
        worker_a.session_id_for(&promote_key),
        worker_b.session_id_for(&promote_key)
    );
    assert_eq!(
        coordinator
            .sessions
            .owner_rg_indexes
            .unowned_local_authority
            .len(),
        0,
        "#19030: deferred PrewarmKeys restoring SharedPromote must clear unowned_local_authority"
    );

    // Assert Case 2 parity (peer-synced SyncImport):
    let (pdec_a, pmeta_a, porig_a) = worker_a
        .entry_with_origin(&peer_key)
        .expect("worker_a must hold peer SyncImport");
    let (pdec_b, pmeta_b, porig_b) = worker_b
        .entry_with_origin(&peer_key)
        .expect("worker_b must hold peer SyncImport");
    assert_eq!(porig_a, SessionOrigin::SyncImport);
    assert_eq!((pdec_a, pmeta_a.owner_rg_id, porig_a), (pdec_b, pmeta_b.owner_rg_id, porig_b));

    // Assert Case 5 (#10582 clobber guard):
    assert_eq!(
        worker_a.entry_with_origin(&clobber_key).map(|(_, _, o)| o),
        Some(SessionOrigin::ForwardFlow),
        "#10582: deferred PrewarmKeys must not clobber a live local ForwardFlow row"
    );

    // Assert Case 3 (#10612 stale-zone fence at worker apply time):
    // Activate with valid zones (1=lan, 2=wan, policy_id=0 as on a synced peer
    // row), then rotate those zones out of forwarding (keeping zone 99 so
    // `zone_id_to_name` stays non-empty and validated) BEFORE the worker drains
    // PrewarmKeys.
    set_ha(&coordinator, false, true);
    queues[0].lock().expect("q").clear();
    let mut stale = synced_entry_port(53_133, 1);
    stale.session_id = 0x18641_13;
    stale.metadata.policy_id = 0;
    stale.metadata.policy_counter = None;
    stale.metadata.ingress_zone = 1;
    stale.metadata.egress_zone = 2;
    let stale_key = stale.key.clone();
    assert_eq!(
        coordinator.upsert_synced_session(stale),
        SyncedImportOutcome::Applied
    );
    queues[0].lock().expect("q").clear();
    set_ha(&coordinator, true, true);
    enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
    coordinator.deferred_prewarm.wait_idle_for_test();

    let mut rotated = coordinator.forwarding.clone();
    rotated.zone_id_to_name.clear();
    rotated.zone_id_to_name.insert(99, "other".to_string());
    rotated.zone_set_validated = true;
    coordinator.set_forwarding_for_test(rotated);

    let drops_before = crate::afxdp::session_glue::STALE_REPLAY_FENCE_DROPS
        .load(Ordering::Relaxed);
    let mut stale_table = SessionTable::new();
    let ha_now = coordinator.ha.rg_runtime.load_full();
    let results = apply_worker_commands(
        &queues[0],
        &mut stale_table,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coordinator.forwarding,
        &ha_now,
        coordinator.dynamic_neighbors_ref(),
        0,
        &mut VecDeque::new(),
    );
    let _ = now_secs;
    assert!(
        stale_table.entry_with_origin(&stale_key).is_none(),
        "#10612: stale-zone key must not be installed by PrewarmKeys"
    );
    assert!(
        results.stale_replay_dropped_keys.contains(&stale_key),
        "#10612: stale-zone key must be reported in stale_replay_dropped_keys"
    );
    assert!(
        crate::afxdp::session_glue::STALE_REPLAY_FENCE_DROPS.load(Ordering::Relaxed) > drops_before,
        "#10612: stale-zone PrewarmKeys drop must bump STALE_REPLAY_FENCE_DROPS"
    );
}

/// #18641 (B1) Overlapping FIFO activations + #7201 per-poll work budget:
/// - RG2 activating while RG1's deferred job is queued runs both in strict
///   FIFO order (RG2 bumps rg_epochs[2] + rg_epochs[0], never aborting RG1's
///   job). Disjoint RG1-only and RG2-only sessions prove BOTH exact total
///   chunk count AND that every RG1 chunk strictly precedes RG2's chunks in
///   the worker queue.
/// - Back-to-back `PrewarmKeys` chunks (> 256 per-poll work budget) split
///   cleanly across worker polls with `commands_backlogged == true`.
#[test]
fn b1_overlapping_fifo_activations_and_bounded_per_poll_drain_budget_18641() {
    let (coordinator, queues) = make_split_rg_coordinator(1);
    set_ha(&coordinator, false, false);

    // Seed 200 sessions on RG1 -> 200 forwards + 200 reverses = 400 keys ->
    // 7 chunks of <= 64 keys (> 4 chunks = 256 per-poll work budget).
    let mut rg1_keys = Vec::new();
    for i in 0..200u16 {
        let entry = synced_entry_port(40_000 + i, 1);
        rg1_keys.push(entry.key.clone());
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
    }
    // Seed 10 RG2-only sessions (forward owned by RG2, published in
    // `sessions[2]`) so Job 2 ALSO emits a distinct `PrewarmKeys` chunk for
    // RG2 (strictly trailing Job 1's 7 RG1 chunks in the single FIFO).
    let mut rg2_keys = Vec::new();
    for i in 0..10u16 {
        let mut entry = synced_entry_port(45_000 + i, 2);
        entry.metadata.owner_rg_id = 2;
        entry.decision.resolution.egress_ifindex = 5;
        entry.decision.resolution.tx_ifindex = 5;
        rg2_keys.push(entry.key.clone());
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &entry,
        );
    }
    queues[0].lock().expect("q").clear();

    // Pause executor, activate RG1 (Job 1), then activate RG2 (Job 2) while
    // Job 1 is still pending in the single FIFO queue.
    coordinator.deferred_prewarm.pause_for_test();
    set_ha(&coordinator, true, false);
    enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
    set_ha(&coordinator, true, true);
    enqueue_deferred_prewarm_for_test(&coordinator, &[2]);
    coordinator.deferred_prewarm.resume_for_test();
    coordinator.deferred_prewarm.wait_idle_for_test();

    // Strip RefreshOwnerRGS so we assert exact PrewarmKeys FIFO ordering and
    // per-poll drain budget splitting.
    queues[0]
        .lock()
        .expect("q")
        .retain(|c| c.prewarm_keys().is_some());
    let chunk_rgs: Vec<Vec<i32>> = queues[0]
        .lock()
        .expect("q")
        .iter()
        .filter_map(|c| match c {
            WorkerCommand::PrewarmKeys { context, .. } => Some(context.activated_rgs.clone()),
            _ => None,
        })
        .collect();
    let rg1_chunk_count = chunk_rgs.iter().filter(|rgs| rgs.as_slice() == [1]).count();
    let rg2_chunk_count = chunk_rgs.iter().filter(|rgs| rgs.as_slice() == [2]).count();
    assert_eq!(
        rg1_chunk_count, 7,
        "expected exactly 7 RG1 PrewarmKeys chunks (400 keys / 64), got {rg1_chunk_count}"
    );
    assert!(
        rg2_chunk_count >= 1,
        "expected at least 1 RG2 PrewarmKeys chunk, got {rg2_chunk_count}"
    );
    let total_chunks = chunk_rgs.len();
    assert_eq!(total_chunks, rg1_chunk_count + rg2_chunk_count);
    let last_rg1_pos = chunk_rgs
        .iter()
        .rposition(|rgs| rgs.as_slice() == [1])
        .expect("RG1 chunks present");
    let first_rg2_pos = chunk_rgs
        .iter()
        .position(|rgs| rgs.as_slice() == [2])
        .expect("RG2 chunks present");
    assert!(
        last_rg1_pos < first_rg2_pos,
        "single FIFO executor must enqueue every RG1 chunk strictly before RG2 chunks: {chunk_rgs:?}"
    );

    let mut table = SessionTable::new();
    let ha_state = coordinator.ha.rg_runtime.load_full();
    let mut scratch = VecDeque::new();
    let first_poll = apply_worker_commands(
        &queues[0],
        &mut table,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coordinator.forwarding,
        &ha_state,
        coordinator.dynamic_neighbors_ref(),
        0,
        &mut scratch,
    );
    let remaining_after_first = queues[0].lock().expect("q").len();
    assert!(
        first_poll.commands_backlogged,
        "first poll must report commands_backlogged=true when >256 prewarm keys are queued"
    );
    assert_eq!(
        total_chunks - remaining_after_first,
        crate::afxdp::worker_queue::WORKER_COMMAND_DRAIN_BUDGET
            / crate::afxdp::shared_ops::PREWARM_KEYS_CHUNK_SIZE,
        "first poll must drain at most WORKER_COMMAND_DRAIN_BUDGET / PREWARM_KEYS_CHUNK_SIZE chunks"
    );

    // Finish draining remaining polls and verify all 200 RG1 and all 10 RG2
    // forwards installed (proving RG2 activation did NOT abort RG1's FIFO job).
    drain_worker(&coordinator, &queues[0], 0, &mut table);
    for k in &rg1_keys {
        assert!(
            table.entry_with_origin(k).is_some(),
            "all RG1 keys must install after overlapping RG1+RG2 FIFO jobs"
        );
    }
    for k in &rg2_keys {
        assert!(
            table.entry_with_origin(k).is_some(),
            "all RG2 keys must install after overlapping RG1+RG2 FIFO jobs"
        );
    }
}

/// #18641 (B1) Seat 1 CRITICAL regression: split-RG cross-RG demotion race.
/// RG1 is active and owns a `SharedPromote` forward `F` whose reverse resolves
/// to RG2 (filed in `reverse_prewarm_sessions[2]`). RG2 activates -> `F` is
/// collected into RG2's deferred job. Then RG1 demotes while RG2 stays active:
/// `DemoteOwnerRGS([1])` demotes `F` to `SyncImport` on W0, and RG2's
/// `PrewarmKeys` runs AFTER `DemoteOwnerRGS([1])` (even in the worst-case race
/// where `shared_sessions` still temporarily shows `SharedPromote`). `F` MUST
/// remain demoted `SyncImport`, NEVER restored to `SharedPromote` or
/// `WorkerLocalImport`.
#[test]
fn b1_split_rg_cross_rg_demotion_never_clobbers_demoted_forward_18641() {
    let (coordinator, queues) = make_split_rg_coordinator(1);
    set_ha(&coordinator, true, false);

    let mut fwd = synced_entry_port(53_201, 1);
    fwd.origin = SessionOrigin::SharedPromote;
    fwd.session_id = 0x18641_201;
    fwd.metadata.owner_rg_id = 1;
    fwd.metadata.fabric_ingress = false;
    let fwd_key = fwd.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &fwd,
    );
    // File `fwd_key` under RG2 in `reverse_prewarm_sessions` (split-RG shape:
    // forward owned by RG1, reverse egress on RG2).
    {
        let mut idx =
            lock_shared_recover(&coordinator.sessions.owner_rg_indexes.reverse_prewarm_sessions);
        idx.entry(2).or_default().insert(fwd_key.clone());
    }
    queues[0].lock().expect("q").clear();

    // Seed W0 with the live SharedPromote copy before RG2 activates.
    let mut w0_table = SessionTable::new();
    let ha_before = coordinator.ha.rg_runtime.load_full();
    let seed_q = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([WorkerCommand::UpsertSynced(
        fwd.clone(),
    )])));
    let _ = apply_worker_commands(
        &seed_q,
        &mut w0_table,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &coordinator.forwarding,
        &ha_before,
        coordinator.dynamic_neighbors_ref(),
        0,
        &mut VecDeque::new(),
    );
    assert_eq!(
        w0_table.entry_with_origin(&fwd_key).map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote)
    );

    // Pause executor and activate RG2 -> RG2's job collects split-RG `F` (owner RG1).
    coordinator.deferred_prewarm.pause_for_test();
    set_ha(&coordinator, true, true);
    enqueue_deferred_prewarm_for_test(&coordinator, &[2]);
    // Demote RG1 while RG2 stays active: `DemoteOwnerRGS([1])` is queued on W0,
    // `rg_epochs[1]` bumps, and `rg_runtime[1].active` becomes false.
    set_ha(&coordinator, false, true);

    // Resume executor: RG2 is still active so RG2's PrewarmKeys is pushed
    // AFTER `DemoteOwnerRGS([1])` on W0!
    coordinator.deferred_prewarm.resume_for_test();
    coordinator.deferred_prewarm.wait_idle_for_test();

    // Simulate the worst-case race where `shared_sessions` still temporarily
    // holds `SharedPromote` (before `demote_shared_owner_rgs` finishes) when W0
    // processes `PrewarmKeys` after `DemoteOwnerRGS([1])`.
    {
        let mut shared = (coordinator.sessions.synced).lock_recover_for_test();
        if let Some(row) = shared.get_mut(&fwd_key) {
            row.origin = SessionOrigin::SharedPromote;
        }
    }

    drain_worker(&coordinator, &queues[0], 0, &mut w0_table);
    assert_eq!(
        w0_table.entry_with_origin(&fwd_key).map(|(_, _, o)| o),
        Some(SessionOrigin::SyncImport),
        "Seat 1 CRITICAL: split-RG PrewarmKeys under RG2 must NOT overwrite demoted RG1 forward with SharedPromote or WorkerLocalImport"
    );
}

/// #18641 (B1) Seat 2 CRITICAL + R2 MINOR regression: live-traffic promotion
/// during the deferred window must NOT clone `SharedPromote` onto sibling
/// workers, AND incarnation A's collect-time `restore_shared_promote_incarnation`
/// must NOT preserve `SharedPromote` for a replacement incarnation B promoted
/// during the deferred window.
/// - Subcase 1: at activation collect time, session `S` is `SyncImport`
///   (`restore_shared_promote_incarnation == None`). During the deferred window,
///   Worker 0 promotes `S` to `SharedPromote`. Sibling Worker 1 MUST install
///   `WorkerLocalImport` while Worker 0 retains `SharedPromote`.
/// - Subcase 2: at activation collect time, incarnation A (`session_id = 100`)
///   is `SharedPromote`. During the deferred window, incarnation A is replaced
///   by incarnation B (`session_id = 200`, `SharedPromote`) promoted on Worker 0.
///   Sibling Worker 1 MUST install `WorkerLocalImport`, NOT `SharedPromote`.
/// - Subcase 3: zero-id generation change (`session_id = 0`, `generation = 1`
///   -> `generation = 2`) promoted on Worker 0 during the deferred window ->
///   sibling Worker 1 MUST install `WorkerLocalImport`, NOT `SharedPromote`.
#[test]
fn b1_live_traffic_promotion_during_deferred_window_installs_replica_on_siblings_18641() {
    // Subcase 1: SyncImport at collect -> live-traffic promotion on W0 during window.
    {
        let (coordinator, queues) = make_split_rg_coordinator(2);
        set_ha(&coordinator, false, true);

        let mut entry = synced_entry_port(53_210, 1);
        entry.origin = SessionOrigin::SyncImport;
        entry.session_id = 0x18641_210;
        let key = entry.key.clone();
        assert_eq!(
            coordinator.upsert_synced_session(entry.clone()),
            SyncedImportOutcome::Applied
        );
        for q in &queues {
            q.lock().expect("q").clear();
        }

        // Activate RG1 with executor paused: `key` is collected while still `SyncImport`.
        coordinator.deferred_prewarm.pause_for_test();
        set_ha(&coordinator, true, true);
        enqueue_deferred_prewarm_for_test(&coordinator, &[1]);

        // Live traffic on Worker 0 promotes `key` to `SharedPromote` in both W0's
        // table and `shared_sessions` during the deferred window.
        let mut promoted = entry;
        promoted.origin = SessionOrigin::SharedPromote;
        promoted.metadata.fabric_ingress = false;
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &promoted,
        );
        let mut w0_table = SessionTable::new();
        let ha_now = coordinator.ha.rg_runtime.load_full();
        let w0_promote_q = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([WorkerCommand::UpsertSynced(
            promoted,
        )])));
        let _ = apply_worker_commands(
            &w0_promote_q,
            &mut w0_table,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &coordinator.forwarding,
            &ha_now,
            coordinator.dynamic_neighbors_ref(),
            0,
            &mut VecDeque::new(),
        );
        assert_eq!(
            w0_table.entry_with_origin(&key).map(|(_, _, o)| o),
            Some(SessionOrigin::SharedPromote)
        );

        // Resume executor so both W0 and W1 receive deferred `PrewarmKeys`.
        coordinator.deferred_prewarm.resume_for_test();
        coordinator.deferred_prewarm.wait_idle_for_test();

        drain_worker(&coordinator, &queues[0], 0, &mut w0_table);
        let mut w1_table = SessionTable::new();
        drain_worker(&coordinator, &queues[1], 1, &mut w1_table);

        assert_eq!(
            w0_table.entry_with_origin(&key).map(|(_, _, o)| o),
            Some(SessionOrigin::SharedPromote),
            "Worker 0 must retain sole SharedPromote local authority"
        );
        assert_eq!(
            w1_table.entry_with_origin(&key).map(|(_, _, o)| o),
            Some(SessionOrigin::WorkerLocalImport),
            "Seat 2 CRITICAL: Worker 1 must install WorkerLocalImport replica, NEVER clone SharedPromote from a post-collect live-traffic promotion"
        );
    }

    // Subcase 2 (nonzero session_id replacement) & Subcase 3 (session_id == 0 generation replacement):
    // incarnation A is SharedPromote at collect time, replaced by incarnation B (also SharedPromote)
    // during the deferred window -> sibling W1 must install WorkerLocalImport, NOT SharedPromote.
    for (port, old_id, old_gen, new_id, new_gen, label) in [
        (53_211u16, 100u64, 1u64, 200u64, 1u64, "nonzero session_id 100->200"),
        (53_212u16, 0u64, 1u64, 0u64, 2u64, "zero-id generation 1->2"),
    ] {
        let (coordinator, queues) = make_split_rg_coordinator(2);
        set_ha(&coordinator, false, true);

        let mut inc_a = synced_entry_port(port, 1);
        inc_a.origin = SessionOrigin::SharedPromote;
        inc_a.session_id = old_id;
        inc_a.generation = old_gen;
        inc_a.metadata.fabric_ingress = false;
        let key = inc_a.key.clone();
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &inc_a,
        );
        for q in &queues {
            q.lock().expect("q").clear();
        }

        coordinator.deferred_prewarm.pause_for_test();
        set_ha(&coordinator, true, true);
        enqueue_deferred_prewarm_for_test(&coordinator, &[1]);

        let mut inc_b = inc_a;
        inc_b.session_id = new_id;
        inc_b.generation = new_gen;
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &inc_b,
        );
        let mut w0_table = SessionTable::new();
        let ha_now = coordinator.ha.rg_runtime.load_full();
        let w0_promote_q = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([WorkerCommand::UpsertSynced(
            inc_b,
        )])));
        let _ = apply_worker_commands(
            &w0_promote_q,
            &mut w0_table,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &coordinator.forwarding,
            &ha_now,
            coordinator.dynamic_neighbors_ref(),
            0,
            &mut VecDeque::new(),
        );

        coordinator.deferred_prewarm.resume_for_test();
        coordinator.deferred_prewarm.wait_idle_for_test();

        drain_worker(&coordinator, &queues[0], 0, &mut w0_table);
        let mut w1_table = SessionTable::new();
        drain_worker(&coordinator, &queues[1], 1, &mut w1_table);

        assert_eq!(
            w0_table.entry_with_origin(&key).map(|(_, _, o)| o),
            Some(SessionOrigin::SharedPromote),
            "Worker 0 must retain SharedPromote for replacement incarnation ({label})"
        );
        assert_eq!(
            w1_table.entry_with_origin(&key).map(|(_, _, o)| o),
            Some(SessionOrigin::WorkerLocalImport),
            "Seat 2 MINOR: incarnation A's restore_shared_promote_incarnation must NOT preserve SharedPromote for replacement incarnation B ({label})"
        );
    }
}

/// #18641 (B1) Seat 2 CRITICAL + Seat 1 MINOR regression (#19145 Seat 1 parity):
/// Under ONE `shared_sessions` lock hold, a reverse `PrewarmKeyItem` must verify
/// BOTH matching derived reverse 5-tuple AND matching incarnation (`session_id`,
/// and `generation` when `session_id == 0`). A stale reverse (`session_id = 100`)
/// transiently coexisting with replacement forward (`session_id = 200`, same
/// 5-tuple & NAT) MUST be skipped.
#[test]
fn b1_reverse_prewarm_skips_stale_incarnation_when_replacement_forward_exists_18641() {
    // Subcase 1: nonzero session_id mismatch (100 vs 200).
    {
        let (coordinator, queues) = make_split_rg_coordinator(1);
        set_ha(&coordinator, false, true);

        let mut old_fwd = synced_entry_port(53_220, 1);
        old_fwd.session_id = 100;
        let fwd_key = old_fwd.key.clone();
        let rev_key = reverse_session_key(&old_fwd.key, old_fwd.decision.nat);
        assert_eq!(
            coordinator.upsert_synced_session(old_fwd.clone()),
            SyncedImportOutcome::Applied
        );
        queues[0].lock().expect("q").clear();

        set_ha(&coordinator, true, true);
        enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
        coordinator.deferred_prewarm.wait_idle_for_test();

        // Replace `shared_sessions[fwd_key]` with incarnation 200 (same 5-tuple & NAT)
        // while `shared_sessions[rev_key]` still transiently holds incarnation 100.
        {
            let mut shared = (coordinator.sessions.synced).lock_recover_for_test();
            let mut new_fwd = old_fwd;
            new_fwd.session_id = 200;
            shared.insert(fwd_key.clone(), new_fwd);
            assert_eq!(
                shared.get(&rev_key).map(|r| r.session_id),
                Some(100),
                "FIXTURE: stale reverse 100 coexists with replacement forward 200"
            );
        }

        queues[0]
            .lock()
            .expect("q")
            .retain(|c| c.prewarm_keys().is_some());
        let mut table = SessionTable::new();
        drain_worker(&coordinator, &queues[0], 0, &mut table);

        assert_eq!(
            table.session_id_for(&fwd_key),
            200,
            "current replacement forward 200 must install"
        );
        assert!(
            table.entry_with_origin(&rev_key).is_none(),
            "Seat 2 CRITICAL: stale reverse (session_id=100) must be skipped when forward is session_id=200"
        );
    }

    // Subcase 2: session_id == 0 with generation mismatch (rev gen=1 vs fwd gen=2).
    {
        let (coordinator, queues) = make_split_rg_coordinator(1);
        set_ha(&coordinator, false, true);

        let mut old_fwd = synced_entry_port(53_221, 1);
        old_fwd.session_id = 0;
        old_fwd.generation = 1;
        let fwd_key = old_fwd.key.clone();
        let rev_key = reverse_session_key(&old_fwd.key, old_fwd.decision.nat);
        assert_eq!(
            coordinator.upsert_synced_session(old_fwd.clone()),
            SyncedImportOutcome::Applied
        );
        queues[0].lock().expect("q").clear();

        set_ha(&coordinator, true, true);
        enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
        coordinator.deferred_prewarm.wait_idle_for_test();

        {
            let mut shared = (coordinator.sessions.synced).lock_recover_for_test();
            let mut new_fwd = old_fwd;
            new_fwd.generation = 2;
            shared.insert(fwd_key.clone(), new_fwd);
            assert_eq!(shared.get(&rev_key).map(|r| r.generation), Some(1));
        }

        queues[0]
            .lock()
            .expect("q")
            .retain(|c| c.prewarm_keys().is_some());
        let mut table = SessionTable::new();
        drain_worker(&coordinator, &queues[0], 0, &mut table);

        assert!(
            table.entry_with_origin(&rev_key).is_none(),
            "zero-id reverse with generation mismatch (1 != 2) must be skipped"
        );
    }
}

/// #18641 (B1) MAJOR 4 & MAJOR 5 regressions:
/// - **Part A (per-RG job scoping):** activating `[RG1, RG2]` together and then
///   demoting ONLY RG2 aborts RG2's deferred job while RG1's job still completes.
/// - **Part B (out-of-range RG `rg_id = 16 >= MAX_RG_EPOCHS`, #2466):** demoting
///   RG 16 bumps `rg_epochs[0]` and fences both the background executor (under
///   worker queue lock) AND worker-side defense in depth (`rg_epochs[0]` +
///   `rg_runtime.get(&16)`).
/// - **Part C (non-speculative #19030 clear):** when a deferred `PrewarmKeys`
///   batch is fenced/aborted before install, `unowned_local_authority` is NOT
///   speculatively cleared.
#[test]
fn b1_multi_rg_partial_demote_out_of_range_rg16_and_unowned_clear_18641() {
    // Part A: multi-RG `[1, 2]` activation, then demote ONLY RG2 -> RG1 completes.
    {
        let (coordinator, queues) = make_split_rg_coordinator(1);
        set_ha(&coordinator, false, false);

        let rg1_entry = synced_entry_port(53_230, 1);
        let rg1_key = rg1_entry.key.clone();
        assert_eq!(
            coordinator.upsert_synced_session(rg1_entry),
            SyncedImportOutcome::Applied
        );
        let mut rg2_entry = synced_entry_port(53_231, 2);
        rg2_entry.metadata.owner_rg_id = 2;
        rg2_entry.decision.resolution.egress_ifindex = 5;
        rg2_entry.decision.resolution.tx_ifindex = 5;
        let rg2_key = rg2_entry.key.clone();
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &rg2_entry,
        );
        queues[0].lock().expect("q").clear();

        coordinator.deferred_prewarm.pause_for_test();
        // Activate BOTH RG1 and RG2 in ONE update_ha_state call.
        set_ha(&coordinator, true, true);
        enqueue_deferred_prewarm_for_test(&coordinator, &[1, 2]);
        // Demote ONLY RG2 before background jobs run.
        set_ha(&coordinator, true, false);
        coordinator.deferred_prewarm.resume_for_test();
        coordinator.deferred_prewarm.wait_idle_for_test();

        let mut table = SessionTable::new();
        drain_worker(&coordinator, &queues[0], 0, &mut table);
        assert!(
            table.entry_with_origin(&rg1_key).is_some(),
            "MAJOR 4: demoting RG2 in a [RG1, RG2] activation must NOT abort still-active RG1's deferred job"
        );
        assert!(
            table.entry_with_origin(&rg2_key).is_none(),
            "MAJOR 4: demoted RG2's deferred job must abort and not install RG2's session"
        );
    }

    // Part B: out-of-range RG 16 (>= MAX_RG_EPOCHS = 16, #2466) demotion fence.
    {
        let (coordinator, queues) = make_split_rg_coordinator(1);
        coordinator
            .update_ha_state(&[HAGroupStatus {
                rg_id: 16,
                active: false,
                ..HAGroupStatus::default()
            }])
            .expect("seed rg16 inactive");

        let mut entry = synced_entry_port(53_232, 16);
        entry.origin = SessionOrigin::SharedPromote;
        entry.session_id = 0x18641_232;
        entry.metadata.owner_rg_id = 16;
        entry.metadata.fabric_ingress = false;
        let key16 = entry.key.clone();
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &entry,
        );
        // #8486 caps peer-supplied `sessions` filings at 15, whereas local
        // `reverse_owner_rg_id` filings are unbounded (`owner_rg.rs:876`); seed
        // bucket 16 directly so activation of RG 16 produces a real deferred job.
        {
            let mut idx = lock_shared_recover(&coordinator.sessions.owner_rg_indexes.sessions);
            idx.entry(16).or_default().insert(key16.clone());
        }
        queues[0].lock().expect("q").clear();

        // Pause executor, activate RG 16, then demote RG 16 -> executor MUST abort via rg_epochs[0].
        coordinator.deferred_prewarm.pause_for_test();
        coordinator
            .update_ha_state(&[HAGroupStatus {
                rg_id: 16,
                active: true,
                ..HAGroupStatus::default()
            }])
            .expect("activate rg16");
        enqueue_deferred_prewarm_for_test(&coordinator, &[16]);
        let ep0_after_activate = coordinator.rg_epochs[0].load(Ordering::Acquire);
        coordinator
            .update_ha_state(&[HAGroupStatus {
                rg_id: 16,
                active: false,
                ..HAGroupStatus::default()
            }])
            .expect("demote rg16");
        assert_ne!(
            coordinator.rg_epochs[0].load(Ordering::Acquire),
            ep0_after_activate,
            "MAJOR 5: demoting out-of-range RG 16 must bump rg_epochs[0]"
        );
        coordinator.deferred_prewarm.resume_for_test();
        coordinator.deferred_prewarm.wait_idle_for_test();

        let cmds = queues[0].lock().expect("q");
        let demote_pos = cmds
            .iter()
            .position(|c| matches!(c, WorkerCommand::DemoteOwnerRGS { owner_rgs } if owner_rgs.contains(&16)))
            .expect("FIXTURE: DemoteOwnerRGS([16]) must be queued");
        assert!(
            cmds.iter().skip(demote_pos + 1).all(|c| c.prewarm_keys().is_none()),
            "MAJOR 5: out-of-range RG 16 demotion must abort deferred PrewarmKeys via rg_epochs[0]"
        );
        drop(cmds);

        // Also test worker defense-in-depth for already-queued RG 16 PrewarmKeys.
        let (coord2, queues2) = make_split_rg_coordinator(1);
        coord2
            .update_ha_state(&[HAGroupStatus {
                rg_id: 16,
                active: false,
                ..HAGroupStatus::default()
            }])
            .expect("seed rg16 inactive");
        publish_shared_session(
            &coord2.sessions.synced,
            &coord2.sessions.nat,
            &coord2.sessions.forward_wire,
            &coord2.sessions.owner_rg_indexes,
            &entry,
        );
        {
            let mut idx = lock_shared_recover(&coord2.sessions.owner_rg_indexes.sessions);
            idx.entry(16).or_default().insert(key16.clone());
        }
        queues2[0].lock().expect("q").clear();
        coord2
            .update_ha_state(&[HAGroupStatus {
                rg_id: 16,
                active: true,
                ..HAGroupStatus::default()
            }])
            .expect("activate rg16");
        enqueue_deferred_prewarm_for_test(&coord2, &[16]);
        coord2.deferred_prewarm.wait_idle_for_test();
        // Now demote RG 16 and keep ONLY PrewarmKeys on W0.
        coord2
            .update_ha_state(&[HAGroupStatus {
                rg_id: 16,
                active: false,
                ..HAGroupStatus::default()
            }])
            .expect("demote rg16");
        queues2[0]
            .lock()
            .expect("q")
            .retain(|c| c.prewarm_keys().is_some());
        assert!(!queues2[0].lock().expect("q").is_empty());
        let mut table2 = SessionTable::new();
        drain_worker(&coord2, &queues2[0], 0, &mut table2);
        assert!(
            table2.entry_with_origin(&key16).is_none(),
            "MAJOR 5: worker defense-in-depth must reject already-queued RG 16 PrewarmKeys after demote"
        );
    }

    // Part C: non-speculative #19030 unowned_local_authority clear:
    // 1. Marked BEFORE `set_ha` with executor paused -> MUST remain marked
    //    immediately on `set_ha` reply (kills synchronous speculative clear).
    // 2. Post-lock install refusal with VALID zones (`clear_unowned_if_installed
    //    == true`) via worker reply-alias bucket overflow (`can_index_reply_alias`
    //    makes `upsert_synced_import` return `false`) -> `unowned_local_authority`
    //    MUST remain marked (kills BOTH moving `remove_under_shared_lock` back
    //    into the first lock hold AND deleting `holds_local_row`).
    // 3. Already-queued `PrewarmKeys` batch whose RG demotes before worker drain
    //    -> rejected by worker fence and `unowned_local_authority` stays marked.
    // 4. Positive control: valid zones on an unblocked worker table installs
    //    `SharedPromote` and clears `unowned_local_authority` to 0.
    {
        let (coordinator, queues) = make_split_rg_coordinator(1);
        set_ha(&coordinator, false, true);

        let mut promote = synced_entry_port(53_233, 1);
        promote.origin = SessionOrigin::SharedPromote;
        promote.session_id = 0x18641_233;
        promote.metadata.policy_id = 0;
        promote.metadata.policy_counter = None;
        promote.metadata.ingress_zone = TEST_LAN_ZONE_ID;
        promote.metadata.egress_zone = TEST_WAN_ZONE_ID;
        promote.metadata.fabric_ingress = false;
        assert!(
            !crate::afxdp::session_glue::synced_entry_is_stale_replay(
                promote.origin,
                &promote.metadata,
                &coordinator.forwarding,
            ),
            "FIXTURE: zones must be VALID so clear_unowned_if_installed == true"
        );
        let key = promote.key.clone();
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &promote,
        );
        // Mark `unowned_local_authority` BEFORE `set_ha`!
        {
            let _shared = (coordinator.sessions.synced).lock_recover_for_test();
            coordinator
                .sessions
                .owner_rg_indexes
                .unowned_local_authority
                .mark_key_under_shared_lock(&key);
        }
        assert_eq!(
            coordinator
                .sessions
                .owner_rg_indexes
                .unowned_local_authority
                .len(),
            1
        );
        queues[0].lock().expect("q").clear();

        // 1. Pause executor, activate RG1, and assert `len() == 1` immediately
        //    at `set_ha` reply (kills synchronous speculative clear).
        coordinator.deferred_prewarm.pause_for_test();
        set_ha(&coordinator, true, true);
        enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
        assert_eq!(
            coordinator
                .sessions
                .owner_rg_indexes
                .unowned_local_authority
                .len(),
            1,
            "MAJOR 4 (Seat 3): unowned_local_authority must NOT be speculatively cleared at set_ha reply before worker install"
        );

        coordinator.deferred_prewarm.resume_for_test();
        coordinator.deferred_prewarm.wait_idle_for_test();
        let saved_cmds: VecDeque<WorkerCommand> = queues[0].lock().expect("q").clone();
        assert!(
            saved_cmds.iter().any(|c| c.prewarm_keys().is_some()),
            "FIXTURE: PrewarmKeys must be queued on W0"
        );

        // 2. Drive a post-lock install refusal with VALID zones (`clear_unowned_if_installed == true`):
        //    fill the worker's IPsec reply-alias bucket to `IPSEC_INNER_ALIAS_BUCKET_BOUND` so
        //    `upsert_synced_import` returns `false` via `can_index_reply_alias`.
        let mut blocked_table = SessionTable::new();
        for spi in 1..=(crate::session::IPSEC_INNER_ALIAS_BUCKET_BOUND as u32) {
            let mut blocker = promote.clone();
            blocker.key.discriminator = crate::session::TunnelDiscriminator::Ipsec(spi);
            blocker.session_id = 0x18641_900 + u64::from(spi);
            blocker.origin = SessionOrigin::SyncImport;
            assert!(
                blocked_table.upsert_synced_import(
                    blocker.into_session_install(1_000),
                    true,
                    0,
                    None
                ),
                "FIXTURE: IPsec reply-alias blocker {spi} must install"
            );
        }
        drain_worker(&coordinator, &queues[0], 0, &mut blocked_table);
        assert!(
            blocked_table.entry_with_origin(&key).is_none()
                && !blocked_table.holds_local_row(&key),
            "FIXTURE: reply-alias bucket conflict must make upsert_synced_import refuse install"
        );
        assert_eq!(
            coordinator
                .sessions
                .owner_rg_indexes
                .unowned_local_authority
                .len(),
            1,
            "MAJOR 4 (Seat 3): valid-zone post-lock install refusal (clear_unowned_if_installed == true) must NOT clear unowned_local_authority"
        );

        // 3. Already-queued batch whose RG demotes before worker drain:
        //    keep ONLY PrewarmKeys on W0, demote RG1, re-mark `unowned_local_authority`
        //    (modeling the race window before `demote_shared_owner_rgs` completes),
        //    and assert the worker fence rejects the batch without clearing the mark.
        {
            let mut q = queues[0].lock().expect("q");
            *q = saved_cmds
                .iter()
                .filter(|c| c.prewarm_keys().is_some())
                .cloned()
                .collect();
        }
        set_ha(&coordinator, false, true);
        {
            let mut shared = (coordinator.sessions.synced).lock_recover_for_test();
            if let Some(row) = shared.get_mut(&key) {
                row.origin = SessionOrigin::SharedPromote;
            }
            coordinator
                .sessions
                .owner_rg_indexes
                .unowned_local_authority
                .mark_key_under_shared_lock(&key);
        }
        let mut demoted_table = SessionTable::new();
        drain_worker(&coordinator, &queues[0], 0, &mut demoted_table);
        assert!(
            demoted_table.entry_with_origin(&key).is_none(),
            "already-queued PrewarmKeys batch must not install after RG1 demotes"
        );
        assert_eq!(
            coordinator
                .sessions
                .owner_rg_indexes
                .unowned_local_authority
                .len(),
            1,
            "MAJOR 4 (Seat 3): already-queued PrewarmKeys rejected by RG demote fence must NOT clear unowned_local_authority"
        );

        // 4. Positive control: re-activate RG1 and drain on a clean worker table
        //    -> installs SharedPromote and clears unowned_local_authority to 0.
        queues[0].lock().expect("q").clear();
        set_ha(&coordinator, true, true);
        enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
        coordinator.deferred_prewarm.wait_idle_for_test();
        let mut clean_table = SessionTable::new();
        drain_worker(&coordinator, &queues[0], 0, &mut clean_table);
        assert_eq!(
            clean_table.entry_with_origin(&key).map(|(_, _, o)| o),
            Some(SessionOrigin::SharedPromote),
            "control: valid-zone install on unblocked worker must install SharedPromote"
        );
        assert_eq!(
            coordinator
                .sessions
                .owner_rg_indexes
                .unowned_local_authority
                .len(),
            0,
            "control: successful SharedPromote install must clear unowned_local_authority"
        );
    }
}

/// #18641 (B1) Seat 1 R2 MAJOR regression: on an inactive owner RG (e.g. RG1
/// already inactive when RG2 activates a split-RG reverse), `PrewarmKeys` MUST
/// block EVERY non-cluster-synced, non-`TunOrigin` origin — specifically
/// `MissingNeighborSeed`, `FabricPuntSeed`, and `WorkerLocalImport` — so none
/// of them can leak or be laundered into `WorkerLocalImport` via
/// `synced_replica_entry` -> `worker_replica_origin()` on an inactive RG.
/// Cluster-synced `SyncImport` on the same inactive RG still installs cleanly.
#[test]
fn b1_inactive_owner_rg_blocks_seed_and_worker_local_import_18641() {
    let (coordinator, queues) = make_split_rg_coordinator(1);
    // RG1 is ALREADY inactive before RG2 activates, so `owner_rg_epoch` for RG1
    // does not change between collect and worker drain — isolating the live
    // `!current_owner_active && is_local_origin_forbidden_on_inactive_rg` gate.
    set_ha(&coordinator, false, false);

    let seed_cases = [
        (53_240u16, SessionOrigin::MissingNeighborSeed, "MissingNeighborSeed"),
        (53_241u16, SessionOrigin::FabricPuntSeed, "FabricPuntSeed"),
        (53_242u16, SessionOrigin::WorkerLocalImport, "WorkerLocalImport"),
    ];
    let mut blocked_keys = Vec::new();
    for (port, origin, label) in seed_cases {
        let mut entry = synced_entry_port(port, 1);
        entry.origin = origin;
        entry.session_id = 0x18641_240 + u64::from(port);
        entry.metadata.owner_rg_id = 1;
        entry.metadata.fabric_ingress = false;
        let key = entry.key.clone();
        publish_shared_session(
            &coordinator.sessions.synced,
            &coordinator.sessions.nat,
            &coordinator.sessions.forward_wire,
            &coordinator.sessions.owner_rg_indexes,
            &entry,
        );
        {
            let mut idx = lock_shared_recover(
                &coordinator.sessions.owner_rg_indexes.reverse_prewarm_sessions,
            );
            idx.entry(2).or_default().insert(key.clone());
        }
        blocked_keys.push((key, label));
    }

    // Control: cluster-synced `SyncImport` owned by inactive RG1 (split-RG reverse on RG2).
    let mut control = synced_entry_port(53_243, 1);
    control.origin = SessionOrigin::SyncImport;
    control.session_id = 0x18641_243;
    control.metadata.owner_rg_id = 1;
    let control_key = control.key.clone();
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &control,
    );
    {
        let mut idx =
            lock_shared_recover(&coordinator.sessions.owner_rg_indexes.reverse_prewarm_sessions);
        idx.entry(2).or_default().insert(control_key.clone());
    }
    queues[0].lock().expect("q").clear();

    // Activate ONLY RG2 (RG1 remains inactive).
    set_ha(&coordinator, false, true);
    enqueue_deferred_prewarm_for_test(&coordinator, &[2]);
    coordinator.deferred_prewarm.wait_idle_for_test();

    // Verify all 4 forward keys were collected into RG2's deferred PrewarmKeys batch.
    {
        let cmds = queues[0].lock().expect("q");
        let queued_fwd_keys: Vec<SessionKey> = cmds
            .iter()
            .filter_map(WorkerCommand::prewarm_keys)
            .flatten()
            .filter(|item| item.forward_key.is_none())
            .map(|item| item.key.clone())
            .collect();
        for (key, label) in &blocked_keys {
            assert!(
                queued_fwd_keys.contains(key),
                "FIXTURE: {label} split-RG forward must reach PrewarmKeys handler"
            );
        }
        assert!(
            queued_fwd_keys.contains(&control_key),
            "FIXTURE: SyncImport control forward must reach PrewarmKeys handler"
        );
    }

    let mut table = SessionTable::new();
    drain_worker(&coordinator, &queues[0], 0, &mut table);

    for (key, label) in blocked_keys {
        assert!(
            table.entry_with_origin(&key).is_none(),
            "Seat 1 R2 MAJOR: {label} on inactive owner RG1 must NOT be installed or laundered into WorkerLocalImport"
        );
    }
    assert_eq!(
        table.entry_with_origin(&control_key).map(|(_, _, o)| o),
        Some(SessionOrigin::SyncImport),
        "control: cluster-synced SyncImport on inactive RG1 must still install as SyncImport"
    );
}

/// #18641 (B1) Seat 1 & Seat 3 R2 MINOR regression: `stop_and_join` sets the
/// cancel flag checked between chunks in `enqueue_prewarm_keys_for_workers`,
/// aborting an in-flight multi-chunk job cleanly without dumping remaining
/// chunks onto tearing-down workers, and `restartable = true` permits a
/// subsequent activation job to run normally.
#[test]
fn b1_stop_and_join_cancels_in_flight_job_between_chunks_18641() {
    let (coordinator, queues) = make_split_rg_coordinator(1);
    set_ha(&coordinator, false, true);

    // Seed 200 RG1 sessions -> 400 deferred keys (200 fwd + 200 rev) = 7 chunks.
    for i in 0..200u16 {
        let entry = synced_entry_port(53_300 + i, 1);
        assert_eq!(
            coordinator.upsert_synced_session(entry),
            SyncedImportOutcome::Applied
        );
    }
    queues[0].lock().expect("q").clear();

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (proceed_tx, proceed_rx) = std::sync::mpsc::channel();
    let entered_tx = Mutex::new(Some(entered_tx));
    let proceed_rx = Mutex::new(Some(proceed_rx));
    coordinator
        .deferred_prewarm
        .set_before_lock_hook_for_test(move |chunk_idx, _worker_idx| {
            if chunk_idx == 0 {
                if let Some(tx) = entered_tx.lock().expect("tx").take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = proceed_rx.lock().expect("rx").take() {
                    let _ = rx.recv();
                }
            }
        });

    set_ha(&coordinator, true, true);
    enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
    entered_rx
        .recv()
        .expect("background executor must enter chunk 0 hook");

    std::thread::scope(|s| {
        let stop_handle = s.spawn(|| {
            coordinator.deferred_prewarm.stop_and_join(true);
        });
        // Wait until `stop_and_join` has published the cancel flag before
        // letting chunk 0 proceed, so chunk 0..6 are all cancelled cleanly.
        while !coordinator.deferred_prewarm.is_cancelled_for_test() {
            std::thread::yield_now();
        }
        let _ = proceed_tx.send(());
        stop_handle.join().expect("stop_and_join thread");
    });

    let pushed_chunks = queues[0]
        .lock()
        .expect("q")
        .iter()
        .filter(|c| c.prewarm_keys().is_some())
        .count();
    assert_eq!(
        pushed_chunks, 0,
        "R2 MINOR: stop_and_join must cancel in-flight multi-chunk job before dumping chunks onto tearing-down workers"
    );

    // Verify `restartable = true` cleared cancel + shutdown so a subsequent
    // activation spawns a fresh executor thread and completes all 7 chunks.
    set_ha(&coordinator, false, true);
    queues[0].lock().expect("q").clear();
    set_ha(&coordinator, true, true);
    enqueue_deferred_prewarm_for_test(&coordinator, &[1]);
    coordinator.deferred_prewarm.wait_idle_for_test();
    let after_restart_chunks = queues[0]
        .lock()
        .expect("q")
        .iter()
        .filter(|c| c.prewarm_keys().is_some())
        .count();
    assert_eq!(
        after_restart_chunks, 7,
        "restartable stop_and_join must allow subsequent activation jobs to run cleanly"
    );
}
