//! #19145 (found in #18641): the RG-activation prewarm resurrects a session that a concurrent
//! delete has just closed.
//!
//! `prewarm_reverse_synced_sessions_for_owner_rgs` (shared_ops/owner_rg.rs)
//! snapshots its candidates under the shared-session lock and RELEASES it. Only
//! then does it:
//! 1. publish each forward's steering row;
//! 2. publish each synthesized reverse into the shared map, and publish its
//!    steering row;
//! 3. push a SNAPSHOT `UpsertSynced` of every forward and reverse to every
//!    worker queue.
//!
//! A `sync_session` delete is served on its own socket and thread, off the
//! server lock that `update_ha_state` runs under (#452,
//! server/handlers/mod.rs). So it can run between the snapshot and those
//! writes. The delete removes the shared rows, deletes their steering rows and
//! pushes `DeleteSynced` to every worker (ha/session_import.rs). The prewarm's
//! later writes then land BEHIND it, and nothing fences them:
//! - the worker upsert has no tombstone check, so the worker re-installs the
//!   closed session;
//! - the shared map regains a reverse whose forward is gone;
//! - the steering map regains rows for the deleted tuples.
//!
//! `PREWARM_AFTER_COLLECT_HOOK_18641` runs a real peer delete at exactly that
//! point.
//!
//! **The control arm** is the same activation with the seam empty. It must
//! produce every row the defect arm says must be absent, or an "absent" would
//! also pass for an activation that writes nothing.

use super::*;
use crate::afxdp::bpf_map::{
    RECORDER_ONLY_MAP_FD, clear_session_map_writes, session_map_writes,
};

const WORKER_ID: u32 = 0;

struct Activation {
    coordinator: Coordinator,
    commands: Arc<crate::afxdp::WorkerCommandQueue>,
    forward: SessionKey,
    reverse: SessionKey,
}

/// Which RG the activation under test brings up, on the split-RG forwarding
/// fixture (WAN on RG1, LAN on RG2). The session's forward is owned by RG1
/// and its reverse resolves to RG2.
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// RG2 is already active and RG1, the forward's owner, activates. The
    /// forward is in the owner index (S), so the republish writes its steering
    /// row (#18641 step 1).
    OwnerActivates,
    /// RG1 stays inactive and RG2, the reverse's RG, activates. The forward is
    /// a candidate only through the reverse-prewarm index, so the PREWARM
    /// writes its steering row (#287/#524).
    SplitReverseActivates,
}

/// The split-RG fixture of
/// `update_ha_state_prewarms_split_rg_reverse_sessions_on_activation`, with
/// RG2 already active for `Shape::OwnerActivates` and inactive for
/// `Shape::SplitReverseActivates`.
///
/// The session is imported through the production verb, so the worker's
/// queue starts with the import's own `UpsertSynced`: the worker held the
/// session before the delete, as it would in production. The steering map
/// is the recorder-only descriptor, so every steering write and delete is
/// observable.
fn seeded_for(shape: Shape) -> Activation {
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
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        WORKER_ID,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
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
                active: matches!(shape, Shape::OwnerActivates),
                ..HAGroupStatus::default()
            },
        ])
        .expect("seed initial HA state");
    let entry = synced_entry_port(52_641, 1);
    let forward = entry.key.clone();
    let reverse = reverse_session_key(&entry.key, entry.decision.nat);
    let imported = coordinator.upsert_synced_session(entry);
    assert!(
        coordinator.synced_session_contains(&forward),
        "FIXTURE: the import must file the forward in the shared map ({imported:?})"
    );
    Activation {
        coordinator,
        commands,
        forward,
        reverse,
    }
}

fn activate(coordinator: &Coordinator, shape: Shape) {
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: matches!(shape, Shape::OwnerActivates),
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                ..HAGroupStatus::default()
            },
        ])
        .expect("activate rg1");
}

/// Drain the worker queue into an existing worker table, the way the worker
/// loop does: in queue order, under the now-current HA runtime.
fn drain_into(a: &Activation, worker_sessions: &mut SessionTable) {
    a.coordinator.deferred_prewarm.wait_idle_for_test();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ha_state = a.coordinator.ha.rg_runtime.load_full();
    let mut scratch = VecDeque::new();
    for _ in 0..64 {
        if a.commands.lock().expect("commands").is_empty() {
            break;
        }
        let _ = apply_worker_commands(
            &a.commands,
            worker_sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &a.coordinator.forwarding,
            &ha_state,
            &dynamic_neighbors,
            WORKER_ID,
            &mut scratch,
        );
    }
    assert!(
        a.commands.lock().expect("commands").is_empty(),
        "FIXTURE: the drain must empty the worker queue"
    );
}

/// Drain the worker queue into a fresh worker table.
fn drain(a: &Activation) -> SessionTable {
    let mut worker_sessions = SessionTable::new();
    drain_into(a, &mut worker_sessions);
    worker_sessions
}

/// The LAST steering record for `key` is a write: the row exists after the
/// activation.
fn steering_row_present(key: &SessionKey) -> bool {
    session_map_writes()
        .iter()
        .rev()
        .find(|record| &record.key == key)
        .is_some_and(|record| record.value.is_some())
}

/// The control arm. With no concurrent delete, the activation must leave:
/// - the forward and its reverse in the shared map;
/// - both steering rows;
/// - both halves installed on the worker.
///
/// These are exactly the rows the defect arm requires to be absent, so the
/// defect arm cannot pass on an activation that writes nothing.
#[test]
fn activation_prewarm_without_a_concurrent_delete_restores_both_halves_18641() {
    assert_activation_restores_both_halves(Shape::OwnerActivates);
}

/// #19145: the control for the split-RG shape, where the prewarm (not the
/// republish) writes the forward's steering row.
#[test]
fn split_rg_activation_without_a_concurrent_delete_restores_both_halves_19145() {
    assert_activation_restores_both_halves(Shape::SplitReverseActivates);
}

fn assert_activation_restores_both_halves(shape: Shape) {
    let a = seeded_for(shape);
    clear_session_map_writes();

    activate(&a.coordinator, shape);

    let mut missing: Vec<&str> = Vec::new();
    if !a.coordinator.synced_session_contains(&a.forward) {
        missing.push("shared forward");
    }
    if !a.coordinator.synced_session_contains(&a.reverse) {
        missing.push("shared reverse (the prewarm synthesizes and publishes it)");
    }
    if !steering_row_present(&a.forward) {
        missing.push("forward steering row");
    }
    if !steering_row_present(&a.reverse) {
        missing.push("reverse steering row");
    }
    // #18792 (P3): activation restores both halves in shared authority + BPF
    // steering without eager worker `PrewarmKeys` fan-out; workers materialize
    // lazily on first packet hit.
    let worker = drain(&a);
    assert!(
        worker.entry_with_origin(&a.forward).is_none()
            && worker.entry_with_origin(&a.reverse).is_none(),
        "#18792 (P3): activation must not eagerly fan out worker entries"
    );
    assert!(
        missing.is_empty(),
        "CONTROL ({shape:?}): the activation did not produce {missing:?}; the defect \
         arm's absences would be vacuous"
    );
}

/// Run the activation with a real peer delete at `seam`, then check that
/// nothing of the deleted session remains: no shared row, no steering row and
/// no worker row, for either half. `window` names the race in the report.
fn assert_delete_at_seam_is_not_undone(
    seam: &'static std::thread::LocalKey<std::cell::RefCell<Option<Box<dyn FnOnce()>>>>,
    window: &str,
    shape: Shape,
) {
    let a = seeded_for(shape);
    clear_session_map_writes();

    let domain = a.coordinator.session_domain().clone();
    let key = a.forward.clone();
    let outcome: std::rc::Rc<std::cell::Cell<Option<SyncedDeleteOutcome>>> =
        std::rc::Rc::new(std::cell::Cell::new(None));
    let record = std::rc::Rc::clone(&outcome);
    seam.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            record.set(Some(domain.delete_synced(key, SyncedDeleteMode::PEER, false)));
        }));
    });

    activate(&a.coordinator, shape);

    assert_eq!(
        outcome.get(),
        Some(SyncedDeleteOutcome::Applied),
        "FIXTURE ({window}, {shape:?}): the seam must have run, and the peer delete must \
         have applied"
    );
    // Properties COLLECTED, not asserted in sequence, so that one run reports
    // every layer that resurrects.
    let mut violations: Vec<String> = Vec::new();
    if a.coordinator.synced_session_contains(&a.forward) {
        violations.push("the shared map holds the deleted forward again".to_string());
    }
    if a.coordinator.synced_session_contains(&a.reverse) {
        violations.push(
            "the shared map holds a reverse whose forward was deleted (the prewarm's \
             reverse publish ran after the delete)"
                .to_string(),
        );
    }
    let writes = session_map_writes();
    let row_records = |key: &SessionKey| {
        writes
            .iter()
            .filter(|r| &r.key == key)
            .map(|r| r.value)
            .collect::<Vec<_>>()
    };
    if steering_row_present(&a.forward) {
        violations.push(format!(
            "the deleted forward's steering row was re-written after the delete. Writes: \
             {:?}",
            row_records(&a.forward)
        ));
    }
    if steering_row_present(&a.reverse) {
        violations.push(format!(
            "the deleted reverse's steering row was re-written after the delete. Writes: \
             {:?}",
            row_records(&a.reverse)
        ));
    }
    let queued: Vec<String> = a
        .commands
        .lock()
        .expect("commands")
        .iter()
        .map(|command| match command {
            WorkerCommand::UpsertSynced(entry) if entry.key == a.forward => {
                "UpsertSynced(forward)".to_string()
            }
            WorkerCommand::UpsertSynced(entry) if entry.key == a.reverse => {
                "UpsertSynced(reverse)".to_string()
            }
            WorkerCommand::PrewarmKeys { keys, .. } => format!("PrewarmKeys({})", keys.len()),
            WorkerCommand::DeleteSynced(key) if *key == a.forward => {
                "DeleteSynced(forward)".to_string()
            }
            WorkerCommand::DeleteSynced(key) if *key == a.reverse => {
                "DeleteSynced(reverse)".to_string()
            }
            WorkerCommand::RefreshOwnerRGS { .. } => "RefreshOwnerRGS".to_string(),
            _ => "other".to_string(),
        })
        .collect();
    let worker = drain(&a);
    if worker.entry_with_origin(&a.forward).is_some() {
        violations.push(format!(
            "the worker re-installed the deleted forward. Queue order: {queued:?}"
        ));
    }
    if worker.entry_with_origin(&a.reverse).is_some() {
        violations.push(format!(
            "the worker re-installed the deleted session's reverse. Queue order: {queued:?}"
        ));
    }
    assert!(
        violations.is_empty(),
        "#19145 resurrection ({window}, {shape:?}): {} of 6 properties violated:\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

/// The defect arm. A peer delete lands after the prewarm's snapshot and
/// before its writes. After the activation and the worker drain, nothing of
/// the deleted session may remain.
#[test]
fn activation_prewarm_does_not_resurrect_a_session_deleted_after_its_snapshot_18641() {
    assert_delete_at_seam_is_not_undone(
        &crate::afxdp::shared_ops::PREWARM_AFTER_COLLECT_HOOK_18641,
        "after the prewarm's snapshot",
        Shape::OwnerActivates,
    );
}

/// #19145: the same window in the split-RG shape. Here the PREWARM writes the
/// forward's steering row, an R-only forward that the republish does not
/// reach, so that write's own fence is what keeps the deleted row deleted.
#[test]
fn split_rg_activation_prewarm_does_not_resurrect_a_session_deleted_after_its_snapshot_19145() {
    assert_delete_at_seam_is_not_undone(
        &crate::afxdp::shared_ops::PREWARM_AFTER_COLLECT_HOOK_18641,
        "after the prewarm's snapshot",
        Shape::SplitReverseActivates,
    );
}

/// #19145: a delete between the prewarm's admitted reverse publish and that
/// reverse's steering write. The reverse IS in the shared map when it is
/// admitted, so only the steering write's own fence can see the delete.
#[test]
fn activation_prewarm_does_not_resurrect_a_session_deleted_after_its_reverse_publish_19145() {
    assert_delete_at_seam_is_not_undone(
        &crate::afxdp::shared_ops::PREWARM_AFTER_REVERSE_PUBLISH_HOOK_19145,
        "after the prewarm's reverse publish",
        Shape::OwnerActivates,
    );
}

/// #19145: the same race in the republish's own window, between its snapshot
/// and its writes. Since #18641 step 1, the republish is the only activation
/// writer of an owner-index forward's steering row. This delete lands after
/// the prewarm has published the reverse and queued both worker restores, so
/// every layer has to see the delete at its own later point.
#[test]
fn activation_republish_does_not_resurrect_a_session_deleted_after_its_snapshot_19145() {
    assert_delete_at_seam_is_not_undone(
        &crate::afxdp::shared_ops::REPUBLISH_AFTER_COLLECT_HOOK_19145,
        "after the republish's snapshot",
        Shape::OwnerActivates,
    );
}

/// #19145 + #19173 + #19191: a live `PrewarmSynced` restore routes through
/// `handle_upsert_synced_command` -> `upsert_synced_import`, so when the
/// shared map still holds the incarnation it preserves both #19173's
/// `install_epoch` carry and #19191's split-RG `FabricRedirect` carry while
/// the forward's owner RG stays inactive and the reverse RG activates.
#[test]
fn prewarm_synced_preserves_incarnation_and_split_rg_redirect_carry_19145() {
    let mut forwarding = test_forwarding_state_split_rgs();
    forwarding.connected_v4.push(ConnectedRouteV4 {
        prefix: PrefixV4::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 80, 0), 24).unwrap()),
        host: Ipv4Addr::new(172, 16, 80, 0),
        ifindex: 12,
        tunnel_endpoint_id: 0,
        table: "inet.0".to_string(),
    });
    forwarding.neighbors.insert(
        (12, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))),
        NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        },
    );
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
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        WORKER_ID,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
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
                active: false,
                ..HAGroupStatus::default()
            },
        ])
        .expect("seed initial HA state");
    let mut entry = synced_entry_port(52_645, 1);
    entry.session_id = 0x19145;
    let forward = entry.key.clone();
    let reverse = reverse_session_key(&entry.key, entry.decision.nat);
    let imported = coordinator.upsert_synced_session(entry);
    assert!(
        coordinator.synced_session_contains(&forward),
        "FIXTURE: the import must file the forward in the shared map ({imported:?})"
    );
    let a = Activation {
        coordinator,
        commands,
        forward,
        reverse,
    };

    let mut worker_sessions = SessionTable::new();
    worker_sessions.set_forwarding_revalidation_gen(1, 1);
    // #18792 (P1): seed worker 0 with the imported forward row directly since
    // synced import no longer pushes eager `UpsertSynced`.
    if let Some(shared_fwd) = a.coordinator.sessions.synced.get_cloned(&a.forward) {
        a.commands
            .lock()
            .expect("commands")
            .push_back(WorkerCommand::UpsertSynced(shared_fwd));
    }
    drain_into(&a, &mut worker_sessions);

    let now_ns = crate::afxdp::neighbor::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let epoch_before = worker_sessions
        .backing_install_epoch_for_cache_hit(&a.forward, now_ns)
        .expect("FIXTURE: initial import must install the forward row");
    let (decision, metadata, _) = worker_sessions
        .entry_with_origin(&a.forward)
        .expect("FIXTURE: forward decision");
    let ha_state = a.coordinator.ha.rg_runtime.load_full();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let derived = crate::afxdp::session_glue::direct_arrival_rederivation(
        &a.coordinator.forwarding,
        &ha_state,
        &dynamic_neighbors,
        now_secs,
        &a.forward,
        &decision,
        &metadata,
        decision.resolution,
    );
    assert_eq!(
        derived.disposition,
        ForwardingDisposition::FabricRedirect,
        "FIXTURE: inactive owner RG1 with fabric configured must derive FabricRedirect"
    );
    assert!(
        worker_sessions.revalidate_forwarding_resolution(&a.forward, derived, None),
        "FIXTURE: persist FabricRedirect on worker row under current generation"
    );
    assert_eq!(
        worker_sessions.backing_install_epoch_for_cache_hit(&a.forward, now_ns),
        Some(epoch_before),
        "FIXTURE: in-place resolution persist must not move install_epoch"
    );

    // Activate RG2 (the reverse's RG) while owner RG1 stays inactive.
    // #18792 (P3): activation synthesizes shared reverse without eager
    // `PrewarmKeys` fan-out; feed a direct `PrewarmKeys` batch to pin
    // #19173/#19191 worker-side incarnation and FabricRedirect carry parity.
    activate(&a.coordinator, Shape::SplitReverseActivates);
    a.coordinator.deferred_prewarm.wait_idle_for_test();
    assert!(
        a.coordinator.synced_session_contains(&a.reverse),
        "split-RG activation must publish shared reverse in-request"
    );
    let ep1 = a.coordinator.rg_epochs[1].load(std::sync::atomic::Ordering::Acquire);
    let ep2 = a.coordinator.rg_epochs[2].load(std::sync::atomic::Ordering::Acquire);
    let ctx = Arc::new(crate::afxdp::types::PrewarmBatchContext {
        activated_rgs: vec![2],
        activated_epochs: vec![(2, ep2)],
        rg_epochs: crate::afxdp::types::RgEpochsHandle(Arc::clone(&a.coordinator.rg_epochs)),
        rg_runtime: crate::afxdp::types::HaRuntimeHandle(Arc::clone(&a.coordinator.ha.rg_runtime)),
        shared: crate::afxdp::types::SharedSessionsHandle(Arc::clone(
            &a.coordinator.sessions.synced,
        )),
        unowned_local_authority: crate::afxdp::types::UnownedLocalAuthorityHandle(Arc::clone(
            &a.coordinator.sessions.owner_rg_indexes.unowned_local_authority,
        )),
        live_served_clocks: crate::afxdp::types::LiveServedRegistryHandle(Arc::clone(
            &a.coordinator.sessions.owner_rg_indexes.live_served_clocks,
        )),
    });
    a.commands
        .lock()
        .expect("commands")
        .push_back(WorkerCommand::PrewarmKeys {
            keys: vec![
                crate::afxdp::types::PrewarmKeyItem {
                    key: a.forward.clone(),
                    forward_key: None,
                    restore_shared_promote_incarnation: None,
                    owner_rg_id: 1,
                    owner_rg_epoch: ep1,
                    batch_rg_id: 2,
                },
                crate::afxdp::types::PrewarmKeyItem {
                    key: a.reverse.clone(),
                    forward_key: Some(a.forward.clone()),
                    restore_shared_promote_incarnation: None,
                    owner_rg_id: 2,
                    owner_rg_epoch: ep2,
                    batch_rg_id: 2,
                },
            ]
            .into(),
            context: ctx,
        });

    drain_into(&a, &mut worker_sessions);
    let (after_decision, _, _) = worker_sessions
        .entry_with_origin(&a.forward)
        .expect("forward must remain installed after live PrewarmSynced");
    assert_eq!(
        after_decision.resolution.disposition,
        ForwardingDisposition::FabricRedirect,
        "#19191: live PrewarmSynced must keep the persisted FabricRedirect while owner RG1 stays inactive"
    );
    let now_after_ns = crate::afxdp::neighbor::monotonic_nanos();
    assert_eq!(
        worker_sessions.backing_install_epoch_for_cache_hit(&a.forward, now_after_ns),
        Some(epoch_before),
        "#19173/#19191: live PrewarmSynced must carry backing_install_epoch without churning the flow cache"
    );
    assert!(
        worker_sessions.entry_with_origin(&a.reverse).is_some(),
        "live PrewarmSynced must also install the synthesized reverse companion"
    );
}

/// #19145 (review Seat 2, mirroring #19147): activation steering writes MUST
/// NOT hold `shared_sessions` across any BPF syscall, and a concurrent delete
/// landing between Phase 1 (claim staging under `shared_sessions`) and Phase 2
/// (BPF commit after unlock) must drop the staged claim so Phase 2 writes
/// nothing.
#[test]
fn activation_steering_never_holds_shared_lock_across_bpf_writes_and_skips_deleted_staged_claim_19145()
{
    // Part 1: assert `shared_sessions` is unlocked on EVERY steering write
    // during both OwnerActivates (republish + reverse) and
    // SplitReverseActivates (prewarm forward + reverse).
    for shape in [Shape::OwnerActivates, Shape::SplitReverseActivates] {
        let a = seeded_for(shape);
        clear_session_map_writes();
        let shared = Arc::clone(&a.coordinator.sessions.synced);
        let observed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_hook = Arc::clone(&observed);
        crate::afxdp::bpf_map::ON_STEERING_WRITE_HOOK_19145.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |key| {
                assert!(
                    shared.all_shards_unlocked_for_test(),
                    "#19145/#19147: shared_sessions shard mutex was HELD during write_steering_row({key:?}) ({shape:?})"
                );
                observed_hook.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }));
        });
        activate(&a.coordinator, shape);
        crate::afxdp::bpf_map::ON_STEERING_WRITE_HOOK_19145.with(|slot| {
            *slot.borrow_mut() = None;
        });
        assert!(
            observed.load(std::sync::atomic::Ordering::Relaxed) >= 2,
            "FIXTURE: expected at least 2 steering writes during {shape:?} activation"
        );
    }

    // Part 2: concurrent delete between Phase 1 (stage claims under
    // `shared_sessions`, then unlock) and Phase 2 (BPF write).
    let a = seeded_for(Shape::SplitReverseActivates);
    clear_session_map_writes();
    let shared_for_hook = Arc::clone(&a.coordinator.sessions.synced);
    let key_for_hook = a.forward.clone();
    let domain_for_hook = a.coordinator.session_domain().clone();
    crate::afxdp::shared_ops::BETWEEN_STEERING_STAGE_AND_COMMIT_19145.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            assert!(
                shared_for_hook.all_shards_unlocked_for_test(),
                "Phase 1 must have released shared_sessions before Phase 2"
            );
            assert!(
                !steering_row_present(&key_for_hook),
                "Phase 1 must have issued ZERO BPF writes for the forward row under shared_sessions"
            );
            let _ = domain_for_hook.delete_synced(
                key_for_hook,
                crate::afxdp::SyncedDeleteMode::PEER,
                false,
            );
        }));
    });
    activate(&a.coordinator, Shape::SplitReverseActivates);
    assert!(
        !steering_row_present(&a.forward),
        "Phase 2 must skip the BPF write after the concurrent delete dropped the staged coordinator claim"
    );
}

/// #19145 (review Seat 1): a reverse `PrewarmSynced` must verify BOTH its own
/// key AND its forward companion under ONE `shared_sessions` lock hold.
/// Against `SyncedDeleteMode::peer_mirror_scoped` (`DeleteSyncedConditional`),
/// `forward` and `reverse` are removed from `shared_sessions` in two separate
/// lock holds and `DeleteSyncedConditional` skips companion teardown when
/// `forward` is absent from the worker; checking only `reverse` would install
/// an orphaned reverse that `DeleteSyncedConditional` can never remove.
#[test]
fn reverse_prewarm_skips_when_scoped_delete_removed_forward_before_companion_19145() {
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
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        WORKER_ID,
        WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
        None,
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

    let mut entry = synced_entry_port(52_647, 1);
    entry.session_id = 0x19145_02;
    let forward = entry.key.clone();
    let reverse = reverse_session_key(&entry.key, entry.decision.nat);
    assert_eq!(
        coordinator.upsert_synced_session(entry),
        crate::afxdp::SyncedImportOutcome::Applied
    );
    let a = Activation {
        coordinator,
        commands,
        forward: forward.clone(),
        reverse: reverse.clone(),
    };

    // Discard the import's own UpsertSynced so the worker starts empty and
    // receives ONLY the activation's deferred PrewarmKeys([forward, reverse]).
    a.commands.lock().expect("commands").clear();
    activate(&a.coordinator, Shape::OwnerActivates);
    a.coordinator.deferred_prewarm.wait_idle_for_test();
    assert!(
        a.coordinator.synced_session_contains(&forward)
            && a.coordinator.synced_session_contains(&reverse),
        "FIXTURE: activation must leave both halves in shared_sessions before split delete"
    );

    // Simulate lock hold 1 of `peer_mirror_scoped`: remove `forward` from
    // `shared_sessions` while `reverse` is STILL present.
    (a.coordinator.sessions.synced).lock_recover_for_test().remove(&forward);
    assert!(
        a.coordinator.synced_session_contains(&reverse),
        "FIXTURE: reverse is still present in the split-lock window"
    );

    // Worker drains [PrewarmSynced(forward), PrewarmSynced(reverse)] right in
    // the split-lock window.
    let mut worker_sessions = SessionTable::new();
    drain_into(&a, &mut worker_sessions);

    // Lock hold 2 of `peer_mirror_scoped`: remove `reverse` and deliver the
    // production `DeleteSyncedConditional` command.
    (a.coordinator.sessions.synced).lock_recover_for_test().remove(&reverse);
    a.commands.lock().expect("commands").push_back(
        WorkerCommand::DeleteSyncedConditional {
            key: forward.clone(),
            expected_id: 0x19145_02,
            companion: Some(reverse.clone()),
            companion_expected_id: 0x19145_02,
        },
    );
    drain_into(&a, &mut worker_sessions);

    assert!(
        worker_sessions.entry_with_origin(&forward).is_none(),
        "forward must stay absent"
    );
    assert!(
        worker_sessions.entry_with_origin(&reverse).is_none(),
        "#19145 (Seat 1): reverse PrewarmSynced must not install an orphaned reverse when forward was already removed before DeleteSyncedConditional"
    );
}

/// #19145 (review Seats 1 & 2): `shared_holds_incarnation` must NEVER wildcard
/// `session_id == 0` and must compare `session_id`, `nat`, `is_reverse`, and
/// `generation` verbatim so a delete-and-recreate on the same 5-tuple cannot
/// be clobbered by a stale prewarm snapshot.
#[test]
fn prewarm_incarnation_rejects_zero_id_wildcard_and_changed_nat_or_generation_19145() {
    use crate::afxdp::shared_ops::shared_holds_incarnation;
    use crate::afxdp::types::SharedIncarnation;

    // Direct matrix on `shared_holds_incarnation`:
    let base = synced_entry_port(52_648, 1);
    let mut map = FastMap::default();
    map.insert(base.key.clone(), base.clone());
    assert!(shared_holds_incarnation(
        &map,
        &base.key,
        SharedIncarnation::of(&base)
    ));

    // 1. Nonzero -> 0 and 0 -> nonzero MUST NOT match.
    let mut nonzero = base.clone();
    nonzero.session_id = 0x19145_AA;
    assert!(
        !shared_holds_incarnation(&map, &base.key, SharedIncarnation::of(&nonzero)),
        "nonzero snapshot must not match current session_id == 0"
    );
    map.insert(base.key.clone(), nonzero.clone());
    assert!(
        !shared_holds_incarnation(&map, &base.key, SharedIncarnation::of(&base)),
        "session_id == 0 snapshot must not match current nonzero session_id"
    );

    // 2. 0 -> 0 with changed generation MUST NOT match.
    let mut gen2 = base.clone();
    gen2.generation = 2;
    map.insert(base.key.clone(), gen2.clone());
    assert!(
        !shared_holds_incarnation(&map, &base.key, SharedIncarnation::of(&base)),
        "0 -> 0 replacement with changed generation must not match"
    );

    // 3. 0 -> 0 with changed NAT MUST NOT match.
    let mut nat2 = base.clone();
    nat2.decision.nat.rewrite_src_port = Some(41_111);
    map.insert(base.key.clone(), nat2.clone());
    assert!(
        !shared_holds_incarnation(&map, &base.key, SharedIncarnation::of(&base)),
        "0 -> 0 replacement with changed NAT must not match"
    );

    // 4. Flipped is_reverse MUST NOT match.
    let mut rev = base.clone();
    rev.metadata.is_reverse = true;
    map.insert(base.key.clone(), rev.clone());
    assert!(
        !shared_holds_incarnation(&map, &base.key, SharedIncarnation::of(&base)),
        "flipped is_reverse must not match"
    );

    // End-to-end activation delete-and-recreate with 0 -> nonzero AND 0 -> 0
    // (changed NAT + generation): the stale prewarm must neither overwrite the
    // replacement on the worker nor publish a reverse for the old NAT.
    for (label, old_id, new_id, new_gen, new_snat_port) in [
        ("nonzero->0", 0x19145_11u64, 0u64, 1u64, None),
        ("0->nonzero", 0u64, 0x19145_22u64, 1u64, None),
        ("0->0 changed gen", 0u64, 0u64, 2u64, None),
        ("0->0 changed nat", 0u64, 0u64, 1u64, Some(42_222u16)),
    ] {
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
        let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        coordinator.workers.register(
            WORKER_ID,
            WorkerRuntimeRecord::for_test(test_worker_handle(commands.clone())),
            None,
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

        let mut old_entry = synced_entry_port(52_649, 1);
        old_entry.session_id = old_id;
        old_entry.decision.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8)));
        old_entry.decision.nat.rewrite_src_port = Some(40_001);
        let forward = old_entry.key.clone();
        let old_reverse = reverse_session_key(&old_entry.key, old_entry.decision.nat);

        let mut new_entry = old_entry.clone();
        new_entry.session_id = new_id;
        new_entry.generation = new_gen;
        if let Some(p) = new_snat_port {
            new_entry.decision.nat.rewrite_src_port = Some(p);
        }
        let expected_nat = new_entry.decision.nat;

        let new_reverse = reverse_session_key(&new_entry.key, new_entry.decision.nat);

        assert_eq!(
            coordinator.upsert_synced_session(old_entry),
            crate::afxdp::SyncedImportOutcome::Applied
        );
        let a = Activation {
            coordinator,
            commands,
            forward: forward.clone(),
            reverse: old_reverse.clone(),
        };

        let domain = a.coordinator.session_domain().clone();
        let key_del = forward.clone();
        let replacement = new_entry.clone();
        crate::afxdp::shared_ops::PREWARM_AFTER_COLLECT_HOOK_18641.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let _ = domain.delete_synced(key_del, crate::afxdp::SyncedDeleteMode::PEER, false);
                assert_eq!(
                    domain.upsert_synced_session(replacement),
                    crate::afxdp::SyncedImportOutcome::Applied
                );
            }));
        });
        activate(&a.coordinator, Shape::OwnerActivates);
        let worker = drain(&a);

        // Stale reverse synthesized from old_entry MUST NOT be admitted. When
        // NAT changed, `old_reverse` must be absent; when the replacement
        // shares the reverse tuple (RG2 active imports its own reverse), the
        // shared reverse MUST carry the replacement's incarnation, never the
        // deleted snapshot's.
        if old_reverse != new_reverse {
            assert!(
                !a.coordinator.synced_session_contains(&old_reverse),
                "{label}: stale prewarm must not admit a reverse for the deleted incarnation"
            );
        } else if let Some(rev) =
            (a.coordinator.sessions.synced).lock_recover_for_test()
                .get(&old_reverse)
                .cloned()
        {
            assert_eq!(
                (rev.session_id, rev.generation),
                (new_id, new_gen),
                "{label}: stale prewarm overwrote the replacement's reverse in shared_sessions"
            );
        }
        // #18792 (P1/P3): shared authority must hold ONLY the replacement's
        // NAT & session_id (never clobbered by stale activation snapshot).
        let shared_fwd = a
            .coordinator
            .sessions
            .synced
            .get_cloned(&forward)
            .unwrap_or_else(|| panic!("{label}: replacement forward must be present in shared_sessions"));
        assert_eq!(
            shared_fwd.decision.nat, expected_nat,
            "{label}: stale activation clobbered the replacement's NAT"
        );
        if new_id != 0 {
            assert_eq!(
                shared_fwd.session_id, new_id,
                "{label}: stale activation clobbered the replacement's session_id"
            );
        } else if old_id != 0 {
            assert_ne!(
                shared_fwd.session_id, old_id,
                "{label}: stale activation restored the deleted nonzero session_id over the replacement"
            );
        }
        assert!(
            worker.entry_with_origin(&forward).is_none(),
            "{label}: #18792 lazy activation must not eagerly populate worker table"
        );
    }
}
