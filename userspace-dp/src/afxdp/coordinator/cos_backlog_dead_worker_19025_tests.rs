//! #19025 review (Codex F3): a worker that dies by panic never runs its CoS
//! teardown (`clear_all_cos_exact_backlogs_for_binding`), so whatever its
//! bindings last published in each interface's `SharedCoSExactBacklog` stays
//! there. A stale exact-demand mask keeps the dead binding's exact rate
//! reserved, so every surviving binding's non-exact surplus stays held to the
//! residual for the life of the backlog object. (#19025's per-binding claim
//! on the residual pool went with #19100.) The dead-worker sweep
//! must clear every slot the dead worker's bindings own, and only those.

use super::*;
use crate::afxdp::types::{
    CONSUMABLE_RATE_COLD_START, ExactDemandQueueMask, RecentExactActivity, SharedCoSExactBacklog,
};
use std::sync::atomic::Ordering;

fn handle_19025() -> WorkerHandle {
    WorkerHandle {
        stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
        session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
        cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
    }
}

fn identity_19025(slot: u32, worker_id: u32) -> BindingIdentity {
    BindingIdentity {
        slot,
        queue_id: slot,
        worker_id,
        interface: Arc::<str>::from("ge-0-0-2"),
        ifindex: 42,
    }
}

#[test]
fn dead_worker_sweep_clears_its_cos_backlog_slots_19025() {
    let mut coordinator = Coordinator::new();
    let dead_rec = WorkerRuntimeRecord::for_test(handle_19025());
    let dead_atomics = dead_rec.handle.runtime_atomics.clone();
    coordinator.workers.register(0, dead_rec, None);
    coordinator
        .workers
        .register(1, WorkerRuntimeRecord::for_test(handle_19025()), None);
    // Slot 2 belongs to worker 0, slot 3 to worker 1.
    coordinator
        .workers
        .identities
        .insert(2, identity_19025(2, 0));
    coordinator
        .workers
        .identities
        .insert(3, identity_19025(3, 1));
    let backlog = Arc::new(SharedCoSExactBacklog::new(3));
    let now_ns = 5_000_000_000u64;
    backlog.publish_demand(2, 1500, ExactDemandQueueMask::EMPTY.with_queue(0));
    backlog.publish_consumable_rate(2, 1_250_000_000);
    backlog.publish_recent_exact_activity(
        2,
        RecentExactActivity {
            rate_bytes: 1_250_000_000,
            single_queue_idx: Some(0),
            multi_mask_lo16: 1,
        },
        now_ns,
    );
    backlog.publish_demand(3, 1500, ExactDemandQueueMask::EMPTY.with_queue(1));
    backlog.publish_consumable_rate(3, 750_000_000);
    backlog.publish_recent_exact_activity(
        3,
        RecentExactActivity {
            rate_bytes: 750_000_000,
            single_queue_idx: Some(1),
            multi_mask_lo16: 1 << 1,
        },
        now_ns,
    );
    coordinator
        .cos
        .exact_backlogs
        .store(Arc::new(std::collections::BTreeMap::from([(
            42,
            backlog.clone(),
        )])));

    // Control: both workers alive, nothing is cleared.
    coordinator.retire_dead_worker_holders();
    assert!(
        backlog.peer_exact_demand_queue_mask(3).counts(0),
        "a LIVE worker's published exact demand must survive the sweep"
    );
    assert_eq!(backlog.published_consumable_rate_bytes(2), 1_250_000_000);
    assert!(backlog.published_recent_exact_activity(2, now_ns).is_some());

    dead_atomics.dead.store(true, Ordering::Relaxed);
    coordinator.retire_dead_worker_holders();
    assert!(
        !backlog.peer_exact_demand_queue_mask(3).counts(0),
        "the dead worker's exact demand survived the sweep: its rate stays reserved \
         and every surviving binding's surplus stays held to the residual"
    );
    assert!(
        !backlog.has_peer_backlog(3),
        "the dead worker's queued exact bytes survived the sweep"
    );
    assert_eq!(
        backlog.published_consumable_rate_bytes(2),
        CONSUMABLE_RATE_COLD_START,
        "the dead worker's consumable_rate_bytes must be cleared by the sweep (#19023)"
    );
    assert_eq!(
        backlog.published_recent_exact_activity(2, now_ns),
        None,
        "the dead worker's recent_exact_* state must be cleared by the sweep (#19023)"
    );
    assert!(
        backlog.peer_exact_demand_queue_mask(2).counts(1),
        "the sweep must clear only the dead worker's slots: worker 1's demand was cleared too"
    );
    assert_eq!(
        backlog.published_consumable_rate_bytes(3),
        750_000_000,
        "the live worker's consumable_rate_bytes must survive the sweep"
    );
    assert_eq!(
        backlog
            .published_recent_exact_activity(3, now_ns)
            .map(|a| a.rate_bytes),
        Some(750_000_000),
        "the live worker's recent_exact_* state must survive the sweep"
    );
    // #19100 removed #19025's per-binding claims on the residual pool, so a
    // dead worker can hold no part of it; what it can still hold, its
    // published exact demand (which reserves its rate and shrinks every
    // survivor's residual), its queued bytes, and its #19023 consumable /
    // recent exact rates, are asserted above.
}

#[test]
fn dead_worker_sweep_counts_and_clears_recent_only_exact_state_19023() {
    let mut coordinator = Coordinator::new();
    let dead_rec = WorkerRuntimeRecord::for_test(handle_19025());
    let dead_atomics = dead_rec.handle.runtime_atomics.clone();
    coordinator.workers.register(0, dead_rec, None);
    coordinator
        .workers
        .identities
        .insert(2, identity_19025(2, 0));
    let backlog = Arc::new(SharedCoSExactBacklog::new(3));
    let now_ns = 5_000_000_000u64;

    // Non-backlogged exact sibling panicked after publishing recent_exact_*
    // with queued_bytes == 0 and demand_queue_mask == EMPTY: clear_slot must
    // still report `held == true` and zero the slot.
    backlog.publish_recent_exact_activity(
        2,
        RecentExactActivity {
            rate_bytes: 625_000_000,
            single_queue_idx: Some(0),
            multi_mask_lo16: 1,
        },
        now_ns,
    );
    assert!(
        backlog.clear_slot(2),
        "clear_slot must count non-zero recent_exact_* as held"
    );
    assert_eq!(backlog.published_recent_exact_activity(2, now_ns), None);
    assert!(
        !backlog.clear_slot(2),
        "a freshly cleared slot must report held == false"
    );

    // Same via retire_dead_worker_holders when only consumable_rate_bytes or
    // recent_exact_* is populated.
    backlog.publish_consumable_rate(2, 500_000_000);
    backlog.publish_recent_exact_activity(
        2,
        RecentExactActivity {
            rate_bytes: 625_000_000,
            single_queue_idx: Some(0),
            multi_mask_lo16: 1,
        },
        now_ns,
    );
    coordinator
        .cos
        .exact_backlogs
        .store(Arc::new(std::collections::BTreeMap::from([(
            42,
            backlog.clone(),
        )])));
    dead_atomics.dead.store(true, Ordering::Relaxed);
    coordinator.retire_dead_worker_holders();
    assert_eq!(
        backlog.published_consumable_rate_bytes(2),
        CONSUMABLE_RATE_COLD_START
    );
    assert_eq!(backlog.published_recent_exact_activity(2, now_ns), None);
}
