// #7209: the SESSION DOMAIN handle — everything the peer-synced import path
// touches, held as shared references rather than reached through
// `&Coordinator`.
//
// WHY THIS TYPE EXISTS. `sync_session` arrives on its own socket and its own
// thread (#452), but it dispatched through the same `Arc<Mutex<ServerState>>`
// as every main-socket verb, so the socket split never split the critical
// section. `apply_snapshot` holds that mutex across a worker-readiness barrier
// (10 s), an mlx5 teardown quiesce (500 ms), worker `join()`s and BPF map-pin
// opens — while Go budgets 3 s for a session round-trip and #5380 ABORTS the
// remainder of a bulk batch on the first transport failure. So contention here
// does not cost latency, it costs up to 255 dropped session mirrors during the
// failover the path exists to serve.
//
// WHY IT IS A HANDLE AND NOT AN `Arc<Coordinator>`. The `Coordinator` has 42
// `&mut self` methods; sharing it would mean interior-mutability for all of
// them. But the import path's own subgraph is already `&self`-only — the type
// system proves it, since `upsert_synced_session(&self)` compiles — and every
// field it reaches is already shared:
//
//   * `sessions`  — `Arc<SessionManager>`; its maps are `Arc<Mutex<..>>`, its
//                   counters atomics, and it has ZERO `&mut self` methods;
//   * `workers`   — `WorkerRecordsReader`, the read-only view onto the SAME
//                   published record map the manager mutates;
//   * `bpf_maps`  — the shared `ArcSwap` CELL, so a `store` after a handle was
//                   taken is still visible to it;
//   * `rg_runtime`— already `Arc<ArcSwap<..>>`;
//   * `neighbors` — `dynamic_neighbors_ref` already returns an `Arc`.
//
// FORWARDING IS THE ONE THAT MOVES, and it moves to something better. The
// import path read `Coordinator::forwarding`, an owned field. It now reads the
// PUBLISHED `RuntimeView` — the same one the packet workers hold. That is not a
// concession made to escape the lock: a session resolved against the published
// forwarding agrees with the tables that will actually carry its packets,
// whereas `self.forwarding` mid-apply is a state no worker is using.
// `Coordinator::republish_runtime_validation` already reads the published
// forwarding in preference to the owned field, for the same reason, and says so.
//
// The two are not observably different today — both production sites that
// assign `self.forwarding` (`coordinator/snapshot_refresh.rs`,
// `coordinator/mod.rs`) publish immediately after, so they cannot diverge
// while a reader holds the mutex.

use super::*;
use crate::afxdp::coordinator::{
    BpfMaps, HaState, NeighborManager, SessionManager, WorkerManager, WorkerRecordsReader,
    lock_ha_recover,
};

/// #9629: machine-readable prefix for a session fast-path refusal that must be
/// retried on the control socket (transitions, joins/leaves, CLEARs).
///
/// Go discriminates on this token (`process_control.go`), exactly like
/// `SYNCED_IMPORT_REFUSED_PREFIX`: a refusal is the CORRECT answer from a
/// HEALTHY helper, not a transport failure. The Go agreement test reads this
/// constant from source rather than pinning a literal.
pub const HA_REFRESH_NEEDS_CONTROL_SOCKET: &str = "ha-refresh-needs-control:";

/// #9629: outcome of the session lease fast path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HaRefreshOutcome {
    /// The refresh landed; count is RGs with a refreshed matching state plus
    /// valid mismatched stored-active leases. Never changes active flags or
    /// membership.
    Served(usize),
    /// The refresh needs the locked main path (CLEAR, membership change,
    /// stored-empty creation, or pure no-op). Caller must NOT store.
    NeedsLock,
}

/// A cloneable, lock-free handle onto the peer-synced session domain.
///
/// Cheap to clone (the live references and two mutation-lifecycle cells are
/// all `Arc`s) and valid for the coordinator's whole life:
/// none of the fields it mirrors is ever REASSIGNED on the `Coordinator` — only
/// mutated through its own interior synchronization — which is what makes a
/// handle taken at startup observe every later change rather than a snapshot.
/// That property is asserted by `session_domain_observes_later_publishes_7209`
/// rather than left to inspection.
#[derive(Clone)]
pub(crate) struct SessionDomain {
    pub(in crate::afxdp) sessions: Arc<SessionManager>,
    pub(in crate::afxdp) workers: WorkerRecordsReader,
    pub(in crate::afxdp) runtime: RuntimeViewReader,
    pub(in crate::afxdp) bpf_maps: Arc<ArcSwap<BpfMaps>>,
    /// #9560: the coordinator's steering-row owner registry, the instance its workers claim
    /// rows in, so an HA delete racing a teardown or bringup sees their claims.
    pub(in crate::afxdp) steering_owners: Arc<crate::afxdp::bpf_map::SteeringRowOwners>,
    pub(in crate::afxdp) rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    pub(in crate::afxdp) dynamic_neighbors: Arc<ShardedNeighborMap>,
    /// #9629: the HA leaf mutex (`HaState::ha_mutex`), shared — not copied —
    /// so the session fast path serializes against the locked path across the
    /// load→decisions→store section. Same `Arc`, same mutex, same µs hold.
    pub(in crate::afxdp) ha_mutex: Arc<Mutex<()>>,
    /// #18792: per-RG epoch counters shared with workers and `SharedSessionSweeper`
    /// so P1 imports stamp `seen_rg_epoch` and sweeper SELF-HEAL detects activation.
    pub(in crate::afxdp) rg_epochs: Arc<[AtomicU32; MAX_RG_EPOCHS]>,
    /// #18792: live event-stream worker handle mirror updated by `Coordinator`
    /// (`start_event_stream` / `stop_with_event_stream`) so off-lock paths
    /// (`ClearSessions`, `delete_policy_batch`, `SharedSessionSweeper`) can emit
    /// HA Close deltas and `RT_FLOW SESSION_CLOSE` for un-materialized shared rows.
    pub(in crate::afxdp) event_stream:
        Arc<arc_swap::ArcSwapOption<crate::event_stream::EventStreamWorkerHandle>>,
    /// #18792: shared recent session delta ring for `SharedSessionSweeper` AGE closes.
    pub(in crate::afxdp) recent_session_deltas: Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
    pub(in crate::afxdp) helper_epoch: Arc<std::sync::atomic::AtomicU64>,
    pub(in crate::afxdp) helper_mutations: Arc<Mutex<HelperMutationStore>>,
    /// #19320: single-flight guard for off-thread `mirror_clear_chunk`
    /// execution so at most one `session-clear` worker runs at a time while
    /// the session/control accept threads stay free to service `update_ha_state`
    /// lease refreshes and control RPCs.
    async_clear_in_flight: Arc<std::sync::atomic::AtomicBool>,
    /// #19320: live `session-clear` worker thread handles tracked so finished
    /// workers are reaped and shutdown joins any in-flight clear before
    /// `stop_with_event_stream()` and the `#9900` quarantine check.
    async_clear_threads: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
    /// #10512 / #19420: helper-owned bounded READ capture store surviving
    /// page-to-page control requests with single-use monotonic token rotation.
    policy_captures: Arc<super::policy_capture::PolicyCaptureStore>,
    /// #6819 §7 test seam, SHARED rather than copied. The six tests that set it
    /// do so on the `Coordinator` after construction; a copied `usize` would
    /// leave the handle reading 0 and every cap assertion would pass against
    /// the production formula instead of the override — a seam that silently
    /// stops seaming.
    #[cfg(test)]
    pub(in crate::afxdp) synced_import_cap_override: Arc<std::sync::atomic::AtomicUsize>,
    /// #9629 test-only rendezvous sender, absent from release builds.
    #[cfg(test)]
    pub(in crate::afxdp) ha_refresh_attempt: Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
    /// #9629 test-only proceed gate paired with `ha_refresh_attempt`. It
    /// prevents the test worker from reaching the lock statement until the
    /// caller has established that the mutex is held.
    #[cfg(test)]
    pub(in crate::afxdp) ha_refresh_proceed: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    /// #9629 test-only holding signal sent inside the acquired ha_mutex
    /// critical section. The paired release gate keeps the worker paused while
    /// the test probes ownership with its own try_lock.
    #[cfg(test)]
    pub(in crate::afxdp) ha_refresh_acquired:
        Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
    #[cfg(test)]
    pub(in crate::afxdp) ha_refresh_acquired_proceed:
        Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    /// #19320 test-only rendezvous fired inside `clear_mirror_with_batch` after
    /// acquiring the clear fence, absent from release builds.
    #[cfg(test)]
    pub(in crate::afxdp) clear_mirror_entered: Arc<Mutex<Option<std::sync::mpsc::Sender<()>>>>,
    /// #19320 test-only proceed gate paired with `clear_mirror_entered`.
    #[cfg(test)]
    pub(in crate::afxdp) clear_mirror_proceed: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
}

/// #10512: recorded outcome summary of one epoch-scoped helper mutation.
///
/// Replayed verbatim when the exact `(epoch, operation_id, mutation_id)`
/// triple is retried, so the replayed response is indistinguishable from the
/// first execution's. Every response field a tuple verb can set lives here.
#[derive(Clone, Debug, Default)]
pub(crate) struct HelperMutationOutcome {
    pub ok: bool,
    pub error: String,
    pub mirror_v4_count: u64,
    pub mirror_v6_count: u64,
    pub mirror_complete: bool,
    pub mirror_fence_id: u64,
    pub mirror_continuation: String,
    pub delete_outcomes: Vec<String>,
    pub delete_complete: bool,
    pub delete_errors: Vec<String>,
}

impl HelperMutationOutcome {
    pub(crate) fn from_response(response: &crate::ControlResponse) -> Self {
        Self {
            ok: response.ok,
            error: response.error.clone(),
            mirror_v4_count: response.session_mirror_v4_count,
            mirror_v6_count: response.session_mirror_v6_count,
            mirror_complete: response.session_mirror_complete,
            mirror_fence_id: response.session_mirror_fence_id,
            mirror_continuation: response.session_mirror_continuation.clone(),
            delete_outcomes: response.policy_delete_outcomes.clone(),
            delete_complete: response.policy_delete_complete,
            delete_errors: response.policy_delete_errors.clone(),
        }
    }

    pub(crate) fn apply_to_response(&self, response: &mut crate::ControlResponse) {
        response.ok = self.ok;
        response.error = self.error.clone();
        response.session_mirror_v4_count = self.mirror_v4_count;
        response.session_mirror_v6_count = self.mirror_v6_count;
        response.session_mirror_complete = self.mirror_complete;
        response.session_mirror_fence_id = self.mirror_fence_id;
        response.session_mirror_continuation = self.mirror_continuation.clone();
        response.policy_delete_outcomes = self.delete_outcomes.clone();
        response.policy_delete_complete = self.delete_complete;
        response.policy_delete_errors = self.delete_errors.clone();
    }
}

/// One recorded epoch-scoped mutation: the mutation id it ran under (for the
/// operation-id-reuse check), its outcome summary (for exact-pair replay),
/// and a recency sequence (for within-epoch LRU).
struct HelperMutationRecord {
    mutation_id: String,
    outcome: HelperMutationOutcome,
    last_used_era: u128,
    last_used: u64,
    eviction_id: u64,
}

/// Ordered oldest-epoch / least-recently-used index for completed records.
///
/// The sequence era preserves recency across `last_used` wrapping; the stable
/// per-record id makes every index key unique, including equal timestamps.
///
/// A completed record is always evictable: `helper_mutation_begin` only marks
/// absent keys in-flight, while an existing record is replayed without a
/// lease. Consequently this index contains no in-flight keys; if it is empty,
/// completion inserts over capacity rather than choosing an in-flight record.
type HelperMutationEvictionIndex =
    std::collections::BTreeMap<(u64, u128, u64, u64), (u64, String)>;
const HELPER_MUTATION_CAPACITY: usize = 16_384;

/// #10512 (F-D), #18396: epoch-scoped LRU mutation store.
///
/// An ordered index keeps the eviction candidate available without rescanning
/// the record map on every completion. Eviction removes the oldest epoch
/// first, then the least-recently-used record within that epoch. Only
/// completed records are indexed, so in-flight operations cannot be selected;
/// when no candidate is available, completion is allowed above capacity.
#[derive(Default)]
pub(crate) struct HelperMutationStore {
    records: std::collections::HashMap<(u64, String), HelperMutationRecord>,
    in_flight: std::collections::HashMap<(u64, String), String>,
    eviction: HelperMutationEvictionIndex,
    used_eviction_ids: std::collections::HashSet<u64>,
    seq: u64,
    sequence_era: u128,
    next_eviction_id: u64,
}


fn next_helper_mutation_recency(store: &mut HelperMutationStore) -> (u128, u64) {
    if store.seq == u64::MAX {
        store.seq = 0;
        store.sequence_era = store.sequence_era.wrapping_add(1);
    } else {
        store.seq += 1;
    }
    (store.sequence_era, store.seq)
}
/// Outcome of `SessionDomain::helper_mutation_begin`.
pub(crate) enum HelperMutationBegin {
    /// The exact triple already ran: replay this outcome without executing.
    Replay(HelperMutationOutcome),
    /// Execute the mutation, then `complete` the lease with its outcome.
    Proceed(HelperMutationLease),
}

/// In-flight guard for one epoch-scoped mutation. Completing records the
/// outcome; dropping without completing (any early return) releases the
/// in-flight mark without recording, so a failed op stays retryable under
/// the same ids and can never be evicted mid-execution.
pub(crate) struct HelperMutationLease {
    mutations: Arc<Mutex<HelperMutationStore>>,
    key: (u64, String),
    mutation_id: String,
    completed: bool,
}

impl HelperMutationLease {
    /// Record the terminal outcome. At capacity, evicts oldest-epoch-first /
    /// LRU-within-epoch; when every record is in-flight the insert runs over
    /// capacity rather than evicting a live op.
    pub(crate) fn complete(mut self, outcome: HelperMutationOutcome) {
        let mut store = self
            .mutations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        store.in_flight.remove(&self.key);
        if store.records.len() >= HELPER_MUTATION_CAPACITY {
            if let Some((_, victim)) = store.eviction.pop_first() {
                if let Some(record) = store.records.remove(&victim) {
                    store.used_eviction_ids.remove(&record.eviction_id);
                }
            }
        }
        let (sequence_era, seq) = next_helper_mutation_recency(&mut store);
        let mut eviction_id = store.next_eviction_id;
        while store.used_eviction_ids.contains(&eviction_id) {
            eviction_id = eviction_id.wrapping_add(1);
        }
        store.next_eviction_id = eviction_id.wrapping_add(1);
        store.used_eviction_ids.insert(eviction_id);
        let mutation_id = std::mem::take(&mut self.mutation_id);
        let key = std::mem::take(&mut self.key);
        store.records.insert(
            key.clone(),
            HelperMutationRecord {
                mutation_id,
                outcome,
                last_used_era: sequence_era,
                last_used: seq,
                eviction_id,
            },
        );
        store
            .eviction
            .insert((key.0, sequence_era, seq, eviction_id), key);
        self.completed = true;
    }
}

impl Drop for HelperMutationLease {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.mutations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .in_flight
            .remove(&self.key);
    }
}

/// #19320: RAII single-flight guard for off-thread `mirror_clear_chunk`
/// execution. Releasing on drop ensures panics, spawn errors, and normal
/// completions all restore clear admission cleanly.
pub(crate) struct AsyncClearGuard {
    in_flight: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for AsyncClearGuard {
    fn drop(&mut self) {
        self.in_flight
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

impl SessionDomain {
    /// #19320: claim the single off-thread `mirror_clear_chunk` worker slot.
    /// Returns `None` if a clear is already running so the accept thread fails
    /// fast without spawning extra threads or blocking.
    pub(crate) fn try_begin_async_clear(&self) -> Option<AsyncClearGuard> {
        use std::sync::atomic::Ordering;
        self.async_clear_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| AsyncClearGuard {
                in_flight: Arc::clone(&self.async_clear_in_flight),
            })
    }

    /// #19320: record a spawned `session-clear` worker handle and reap any
    /// already-finished prior handles without blocking the accept thread.
    pub(crate) fn register_async_clear_thread(&self, handle: std::thread::JoinHandle<()>) {
        let finished: Vec<std::thread::JoinHandle<()>> = {
            let mut threads = self
                .async_clear_threads
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut done = Vec::new();
            let mut remaining = Vec::with_capacity(threads.len().saturating_add(1));
            for existing in threads.drain(..) {
                if existing.is_finished() {
                    done.push(existing);
                } else {
                    remaining.push(existing);
                }
            }
            remaining.push(handle);
            *threads = remaining;
            done
        };
        for handle in finished {
            if let Err(panic) = handle.join() {
                eprintln!("xpf-userspace-dp: session-clear thread panicked: {panic:?}");
            }
        }
    }

    /// #19320: join every tracked `session-clear` worker thread. Called during
    /// daemon shutdown after both accept loops have exited so no clear overlaps
    /// `stop_with_event_stream()` and any `#9900` panic quarantine completes
    /// before the exit-code check reads `quarantined_after_panic`.
    pub(crate) fn join_async_clear_threads(&self) {
        let handles: Vec<std::thread::JoinHandle<()>> = {
            let mut threads = self
                .async_clear_threads
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *threads)
        };
        for handle in handles {
            if let Err(panic) = handle.join() {
                eprintln!("xpf-userspace-dp: session-clear thread panicked: {panic:?}");
            }
        }
    }
    /// Session mutations from a previous helper generation must not be applied
    /// after a restart. Zero preserves compatibility with pre-epoch peers.
    /// Monotonic re-adopt (P12, permit_epoch precedent): stale in-flight
    /// epochs from a superseded boot may still land first and are accepted
    /// (they execute once, idempotently); anything older than the adopted
    /// epoch is rejected; anything newer re-adopts. The old latch-on-first
    /// wedged double restarts (stale N+1 latching forever against N+2).
    pub(crate) fn accepts_helper_epoch(&self, epoch: u64) -> bool {
        if epoch == 0 {
            return true;
        }
        use std::sync::atomic::Ordering;
        let mut current = self.helper_epoch.load(Ordering::Acquire);
        loop {
            if epoch == current {
                return true;
            }
            if epoch < current {
                return false;
            }
            match self.helper_epoch.compare_exchange(
                current,
                epoch,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }
    /// Begin one epoch-scoped mutation. Returns the recorded outcome when the
    /// exact `(epoch, operation_id, mutation_id)` triple already ran — the
    /// caller replays it and returns without executing. Otherwise marks the
    /// op in-flight and returns a lease the caller completes with the
    /// terminal outcome (dropping it uncompleted releases the mark, so a
    /// failed op stays retryable). Reusing an operation id with a DIFFERENT
    /// mutation id is rejected; a NEW operation id carrying a known mutation
    /// id (repair/retry-after-unknown-outcome) proceeds and re-executes.
    pub(crate) fn helper_mutation_begin(
        &self,
        epoch: u64,
        operation_id: &str,
        mutation_id: &str,
    ) -> Result<HelperMutationBegin, &'static str> {
        let mut store = self
            .helper_mutations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (epoch, operation_id.to_string());
        if let Some(in_flight_mutation_id) = store.in_flight.get(&key) {
            return if in_flight_mutation_id == mutation_id {
                Err("operation-in-flight")
            } else {
                Err("operation-id-reused")
            };
        }
        let replay = store
            .records
            .get(&key)
            .map(|record| (record.mutation_id.clone(), record.outcome.clone()));
        if let Some((recorded_mutation, outcome)) = replay {
            if recorded_mutation != mutation_id {
                return Err("operation-id-reused");
            }
            let (old_last_used_era, old_last_used, eviction_id) = store
                .records
                .get(&key)
                .map(|record| {
                    (
                        record.last_used_era,
                        record.last_used,
                        record.eviction_id,
                    )
                })
                .expect("replayed mutation record remains present");
            store
                .eviction
                .remove(&(epoch, old_last_used_era, old_last_used, eviction_id))
                .expect("completed mutation record is eviction-indexed");
            let (sequence_era, seq) = next_helper_mutation_recency(&mut store);
            debug_assert!(!store
                .eviction
                .contains_key(&(epoch, sequence_era, seq, eviction_id)));
            if let Some(record) = store.records.get_mut(&key) {
                record.last_used_era = sequence_era;
                record.last_used = seq;
            }
            store
                .eviction
                .insert((epoch, sequence_era, seq, eviction_id), key);
            return Ok(HelperMutationBegin::Replay(outcome));
        }
        store.in_flight.insert(key.clone(), mutation_id.to_string());
        Ok(HelperMutationBegin::Proceed(HelperMutationLease {
            mutations: Arc::clone(&self.helper_mutations),
            key,
            mutation_id: mutation_id.to_string(),
            completed: false,
        }))
    }
    /// #9629 test-only rendezvous: notify immediately before the fast path
    /// attempts its shared HA leaf mutex. The production build has no sender
    /// field or callback, so this cannot alter the lock ordering.
    #[cfg(test)]
    pub(crate) fn set_ha_refresh_attempt_sender_for_test(
        &self,
        sender: std::sync::mpsc::Sender<()>,
    ) {
        *self
            .ha_refresh_attempt
            .lock()
            .expect("HA refresh test hook lock") = Some(sender);
    }

    /// #9629 test-only rendezvous that gates the lock attempt after the
    /// pre-lock notification. The gate makes the held-mutex witness
    /// schedule-deterministic instead of relying on notification timing.
    #[cfg(test)]
    pub(crate) fn set_ha_refresh_rendezvous_for_test(
        &self,
        sender: std::sync::mpsc::Sender<()>,
        proceed: std::sync::mpsc::Receiver<()>,
    ) {
        self.set_ha_refresh_attempt_sender_for_test(sender);
        *self
            .ha_refresh_proceed
            .lock()
            .expect("HA refresh proceed hook lock") = Some(proceed);
    }
    /// #9629 test-only acquisition rendezvous paired with the pre-lock
    /// rendezvous. The sender fires inside the production critical section,
    /// then the receiver keeps that section held until the test probes it.
    #[cfg(test)]
    pub(crate) fn set_ha_refresh_acquired_rendezvous_for_test(
        &self,
        sender: std::sync::mpsc::Sender<()>,
        proceed: std::sync::mpsc::Receiver<()>,
    ) {
        *self
            .ha_refresh_acquired
            .lock()
            .expect("HA refresh acquired hook lock") = Some(sender);
        *self
            .ha_refresh_acquired_proceed
            .lock()
            .expect("HA refresh acquired proceed hook lock") = Some(proceed);
    }
    /// #19320 test-only rendezvous inside `clear_mirror_with_batch` (after the
    /// clear fence is acquired). Absent from release builds.
    #[cfg(test)]
    pub(crate) fn set_clear_mirror_rendezvous_for_test(
        &self,
        entered: std::sync::mpsc::Sender<()>,
        proceed: std::sync::mpsc::Receiver<()>,
    ) {
        *self
            .clear_mirror_entered
            .lock()
            .expect("clear_mirror entered hook lock") = Some(entered);
        *self
            .clear_mirror_proceed
            .lock()
            .expect("clear_mirror proceed hook lock") = Some(proceed);
    }

    /// Build a handle from the coordinator's own shared parts.
    ///
    /// Takes borrows of the live fields rather than an `&Coordinator`, so it
    /// can be called from inside `Coordinator::new`'s struct construction —
    /// and so the compiler enforces that it reads exactly these six live
    /// sources (plus the test-only cap seam).
    pub(in crate::afxdp) fn new(
        sessions: &Arc<SessionManager>,
        workers: &WorkerManager,
        ha: &HaState,
        neighbors: &NeighborManager,
        bpf_maps: &Arc<ArcSwap<BpfMaps>>,
        steering_owners: &Arc<crate::afxdp::bpf_map::SteeringRowOwners>,
        rg_epochs: &Arc<[AtomicU32; MAX_RG_EPOCHS]>,
        event_stream: &Arc<arc_swap::ArcSwapOption<crate::event_stream::EventStreamWorkerHandle>>,
        recent_session_deltas: &Arc<Mutex<VecDeque<SessionDeltaInfo>>>,
        #[cfg(test)] synced_import_cap_override: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        Self {
            sessions: Arc::clone(sessions),
            workers: workers.records_reader(),
            runtime: ha.runtime_reader(),
            bpf_maps: Arc::clone(bpf_maps),
            steering_owners: Arc::clone(steering_owners),
            rg_runtime: Arc::clone(&ha.rg_runtime),
            ha_mutex: Arc::clone(&ha.ha_mutex),
            rg_epochs: Arc::clone(rg_epochs),
            event_stream: Arc::clone(event_stream),
            recent_session_deltas: Arc::clone(recent_session_deltas),
            dynamic_neighbors: Arc::clone(&neighbors.dynamic),
            helper_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            helper_mutations: Arc::new(Mutex::new(HelperMutationStore::default())),
            async_clear_in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            async_clear_threads: Arc::new(Mutex::new(Vec::new())),
            policy_captures: Arc::new(super::policy_capture::PolicyCaptureStore::default()),
            #[cfg(test)]
            synced_import_cap_override: Arc::clone(synced_import_cap_override),
            #[cfg(test)]
            ha_refresh_attempt: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            ha_refresh_proceed: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            ha_refresh_acquired: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            ha_refresh_acquired_proceed: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            clear_mirror_entered: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            clear_mirror_proceed: Arc::new(Mutex::new(None)),
        }
    }

    /// The PUBLISHED forwarding state — the one the packet workers hold.
    ///
    /// One load, bound to a guard by the caller: two loads inside one import
    /// can straddle a publish and pair halves across generations, which is the
    /// defect #6592 closed and the reason [`RuntimeViewReader::load`] is the
    /// single-load primitive.
    #[inline]
    pub(in crate::afxdp) fn runtime_view(&self) -> arc_swap::Guard<Arc<RuntimeView>> {
        self.runtime.load()
    }
}

/// #7209: ONE load of the published runtime view, for the span of ONE request.
///
/// The single-load discipline is STRUCTURAL here rather than a comment. A
/// handler that took `synced_routing_domain` and `zone_name_to_id` as separate
/// calls would take two loads, and two loads inside one import can resolve the
/// session's domain against one generation and its zones against another — the
/// pairing defect #6592 closed, reintroduced one layer up. Holding the guard in
/// the type makes that impossible to write by accident.
pub(crate) struct SessionDomainView<'a> {
    domain: &'a SessionDomain,
    view: arc_swap::Guard<Arc<RuntimeView>>,
}


/// The READ wire deliberately uses compact `4`/`6` family tags rather than
/// leaking Linux's `AF_INET`/`AF_INET6` values (`2`/`10`) into Go.
pub(crate) fn policy_wire_family(addr_family: u8) -> u8 {
    match addr_family as i32 {
        libc::AF_INET => 4,
        libc::AF_INET6 => 6,
        _ => 0,
    }
}

pub(crate) fn policy_tuple_from_key(
    key: &SessionKey,
) -> Option<crate::protocol::SessionPolicyTuple> {
    let family = policy_wire_family(key.addr_family);
    (family != 0).then(|| crate::protocol::SessionPolicyTuple {
        addr_family: family,
        protocol: key.protocol,
        src_ip: key.src_ip.to_string(),
        dst_ip: key.dst_ip.to_string(),
        src_port: key.src_port,
        dst_port: key.dst_port,
        tunnel_discriminator: key.discriminator.to_wire(),
        routing_domain: key.routing_domain,
    })
}

pub(crate) fn policy_match_from_parts(
    key: &SessionKey,
    metadata: &SessionMetadata,
    decision_nat: crate::nat::NatDecision,
    session_id: u64,
    created_ns: u64,
) -> Option<crate::protocol::SessionPolicyMatch> {
    let family = policy_wire_family(key.addr_family);
    let tuple = policy_tuple_from_key(key)?;
    Some(crate::protocol::SessionPolicyMatch {
        addr_family: family,
        routing_domain: key.routing_domain,
        tuple,
        reverse_key: None,
        policy_id: metadata.policy_id,
        created_secs: created_ns / 1_000_000_000,
        created_ns,
        expected_rt_flow_session_id: session_id,
        expected_companion_rt_flow_session_id: 0,
        // #10626: rename-rematch inputs for the Go capture. Zones come from
        // the live metadata; DNAT-ness is a translated dst (covers NPTv6 too,
        // which rewrites dst with no port rewrite — same rule the legacy Go
        // path applies to SessFlagDNAT + NATDstIP).
        ingress_zone_id: metadata.ingress_zone,
        egress_zone_id: metadata.egress_zone,
        dnat: decision_nat.rewrite_dst.is_some(),
        nat_dst_ip: decision_nat
            .rewrite_dst
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
        nat_dst_port: decision_nat.rewrite_dst_port.unwrap_or(0),
    })
}
impl SessionDomain {
    /// Take this request's view. Cheap (one `ArcSwap` load), and the guard is
    /// held for as long as the returned value lives.
    #[inline]
    pub(crate) fn view(&self) -> SessionDomainView<'_> {
        SessionDomainView {
            domain: self,
            view: self.runtime.load(),
        }
    }

    /// Entries currently in the shared synced map.
    ///
    /// ENTRIES, not logical sessions: an admitted forward publishes two (itself
    /// and its synthesized reverse companion), which is the same distinction
    /// `synced_import_cap_for` is built around. Exposed so a test can assert an
    /// import LANDED, through the same handle the off-lock dispatch used —
    /// asserting on the control response alone would pass for a handler that
    /// acked without publishing.
    pub(crate) fn synced_entry_count(&self) -> usize {
        self.sessions.synced.len()
    }

    /// #18792: emit `RT_FLOW SESSION_CLOSE` for an un-materialized shared
    /// forward row (`materialized_workers == 0`) closed by `ClearSessions`
    /// (`close_class = 7`) or `delete_policy_batch` (`close_class = 8`).
    ///
    /// Gated on active forwarding RG (`node_forwards_session_rg`) and
    /// non-`LocalTun`/non-`FabricPuntSeed` origin to match
    /// `SessionTable::delete_with_control_close` exactly (standby nodes never
    /// emit live `RT_FLOW SESSION_CLOSE` on ClearSessions / policy delete).
    pub(in crate::afxdp::ha) fn emit_unmaterialized_rt_flow_close(
        &self,
        forwarding: &ForwardingState,
        entry: &SyncedSessionEntry,
        close_class: u8,
    ) {
        if entry.metadata.is_reverse
            || entry.materialized_workers != 0
            || entry.origin.is_local_tun_origin()
            || entry.origin.is_transient_local_seed()
        {
            return;
        }
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        let ha_state = self.rg_runtime.load();
        if !crate::afxdp::session_glue::node_forwards_session_rg(
            ha_state.as_ref(),
            entry.metadata.owner_rg_id,
            now_secs,
        ) {
            return;
        }
        let Some(es) = self.event_stream.load_full() else {
            return;
        };
        // #19068: claim the node-wide RT_FLOW close slot after all active-RG
        // and event-stream guards so a ClearSessions / policy-delete close
        // racing a worker expiry Close never double-emits RT_FLOW SESSION_CLOSE.
        if !self
            .sessions
            .owner_rg_indexes
            .rt_flow_close_claims
            .try_claim(entry.session_id)
        {
            return;
        }
        let mut delta = crate::session::SessionDelta::from_shared(
            entry,
            crate::session::SessionDeltaKind::Close,
        )
        .without_unmeasured_rt_flow_volume();
        delta.tcp_close_class = close_class;
        let app_id = forwarding.app_catalog.lookup_admitted(
            delta.key.protocol,
            delta.key.src_port,
            delta.key.dst_port,
            delta.metadata.is_reverse,
            delta.decision.nat.rewrite_dst_port,
        );
        let reresolved_policy_id = forwarding.policy.reresolve_session_policy_id(
            delta.metadata.policy_counter.as_ref(),
            delta.metadata.policy_id,
        );
        let policy_generation = if delta.metadata.policy_counter.is_some() {
            forwarding.config_generation
        } else {
            delta.policy_generation
        };
        let rt_flow_ingress_ifindex =
            crate::afxdp::session_delta::resolve_rt_flow_ingress_ifindex(forwarding, &delta.metadata);
        es.emit_session_close_rt_flow(
            &delta,
            app_id,
            rt_flow_ingress_ifindex,
            reresolved_policy_id,
            policy_generation,
        );
    }

    /// #18792: emit BOTH an HA Close delta (event stream + `recent_session_deltas`)
    /// AND an `RT_FLOW SESSION_CLOSE` (`RT_FLOW_CLOSE_REASON_TIMEOUT`,
    /// `tcp_close_class = 0`) when `SharedSessionSweeper` ages out an active-RG
    /// un-materialized shared forward row.
    pub(in crate::afxdp::ha) fn emit_shared_sweeper_close(
        &self,
        forwarding: &ForwardingState,
        entry: &SyncedSessionEntry,
    ) {
        if entry.metadata.is_reverse {
            return;
        }
        let delta = crate::session::SessionDelta::from_shared(
            entry,
            crate::session::SessionDeltaKind::Close,
        );
        // Idle-timeout AGE close carries reason TIMEOUT (0) unless a TCP close
        // class (FIN/RST) was already recorded on the shared entry.
        let ident = BindingIdentity {
            slot: 0,
            queue_id: 0,
            worker_id: 0,
            interface: Arc::from("shared-gc"),
            ifindex: entry.metadata.ingress_ifindex as i32,
        };
        let info = crate::afxdp::session_delta::session_delta_info(
            &ident,
            &delta,
            &forwarding.zone_id_to_name,
        );
        crate::afxdp::worker::push_recent_session_delta(
            &mut crate::sync_util::lock_tolerant(&self.recent_session_deltas),
            info,
        );
        if let Some(es) = self.event_stream.load_full() {
            // Bounded wait so `Coordinator::stop_inner` can never block for
            // minutes if the event stream consumer is stalled/disconnected.
            // #20305: NEVER discard a failed lossless Close push after local
            // removal (#2874 deliver-or-resync contract). Latch the durable
            // sweeper resync obligation (owner-RG mask + worker delta-loss
            // wakeup) so the peer converges once the stream drains/reconnects.
            if es
                .push_delta_lossless_within(
                    &delta,
                    &forwarding.zone_name_to_id,
                    std::time::Duration::from_millis(50),
                )
                .is_err()
            {
                self.sessions
                    .owner_rg_indexes
                    .sweeper_resync
                    .record_close_loss(entry.metadata.owner_rg_id, &delta);
            }
            // #19068: HA close above stays unconditional; gate only the
            // RT_FLOW SESSION_CLOSE emission so a sweeper AGE racing a worker
            // close never emits duplicate RT_FLOW records for one session_id.
            if self
                .sessions
                .owner_rg_indexes
                .rt_flow_close_claims
                .try_claim(delta.session_id)
            {
                // #20294: shared rows never measure byte volume; omit unmeasured
                // packet counts on RT_FLOW close so nonzero packets are never
                // exported beside zero bytes.
                let rt_flow_delta = delta.without_unmeasured_rt_flow_volume();
                let app_id = forwarding.app_catalog.lookup_admitted(
                    rt_flow_delta.key.protocol,
                    rt_flow_delta.key.src_port,
                    rt_flow_delta.key.dst_port,
                    rt_flow_delta.metadata.is_reverse,
                    rt_flow_delta.decision.nat.rewrite_dst_port,
                );
                let reresolved_policy_id = forwarding.policy.reresolve_session_policy_id(
                    rt_flow_delta.metadata.policy_counter.as_ref(),
                    rt_flow_delta.metadata.policy_id,
                );
                let policy_generation = if rt_flow_delta.metadata.policy_counter.is_some() {
                    forwarding.config_generation
                } else {
                    rt_flow_delta.policy_generation
                };
                let rt_flow_ingress_ifindex =
                    crate::afxdp::session_delta::resolve_rt_flow_ingress_ifindex(
                        forwarding,
                        &rt_flow_delta.metadata,
                    );
                es.emit_session_close_rt_flow(
                    &rt_flow_delta,
                    app_id,
                    rt_flow_ingress_ifindex,
                    reresolved_policy_id,
                    policy_generation,
                );
            }
        }
    }
    /// Decode one READ tuple to a session key for an identity-conditional
    /// policy delete (Delete intent: an unstatable discriminator under-matches
    /// to `None`, and validation against the live derivation refuses rather
    /// than deleting by it anyway). The tuple's family tag is the compact 4/6
    /// (`policy_wire_family`), not `AF_INET`/`AF_INET6`, and its routing domain
    /// is RAW (0 = default instance, stated) — never the #7239 wire codec —
    /// so no domain decode applies. Inverse of `policy_tuple_from_key` for
    /// the delete path's exact-key needs.
    fn policy_key_from_tuple(
        tuple: &crate::protocol::SessionPolicyTuple,
    ) -> Result<SessionKey, String> {
        let discriminator = match crate::session::TunnelDiscriminator::from_wire(
            tuple.tunnel_discriminator,
        ) {
            crate::session::WireDiscriminator::Present(discriminator) => discriminator,
            crate::session::WireDiscriminator::Absent
            | crate::session::WireDiscriminator::Unrecognized => {
                crate::session::TunnelDiscriminator::None
            }
        };
        let addr_family = match tuple.addr_family {
            4 => libc::AF_INET as u8,
            6 => libc::AF_INET6 as u8,
            other => return Err(format!("policy tuple family {other}")),
        };
        let src_ip = tuple
            .src_ip
            .parse()
            .map_err(|e| format!("parse policy tuple src_ip {}: {e}", tuple.src_ip))?;
        let dst_ip = tuple
            .dst_ip
            .parse()
            .map_err(|e| format!("parse policy tuple dst_ip {}: {e}", tuple.dst_ip))?;
        Ok(SessionKey {
            addr_family,
            protocol: tuple.protocol,
            src_ip,
            dst_ip,
            src_port: tuple.src_port,
            dst_port: tuple.dst_port,
            discriminator,
            routing_domain: tuple.routing_domain,
        })
    }

    /// #10512: decode + validate one wire micro-batch, then run it. The
    /// `PolicyDeleteItem` worker type never crosses to the server layer, so
    /// the sync handler enters here with the wire matches. ANY malformed
    /// match fails the WHOLE batch closed: the capture is the delete's
    /// authorization, and a batch that cannot name every companion exactly
    /// must not run.
    pub(crate) fn delete_policy_batch_matches(
        &self,
        matches: &[crate::protocol::SessionPolicyMatch],
        forward_only: bool,
    ) -> (Vec<crate::afxdp::SyncedDeleteOutcome>, bool, Vec<String>) {
        let mut items = Vec::with_capacity(matches.len());
        for m in matches {
            if m.expected_rt_flow_session_id == 0 {
                return (
                    Vec::new(),
                    false,
                    vec!["policy-batch-identity-missing".to_string()],
                );
            }
            let forward = match Self::policy_key_from_tuple(&m.tuple) {
                Ok(key) => key,
                Err(err) => {
                    return (
                        Vec::new(),
                        false,
                        vec![format!("policy-batch-forward-key:{err}")],
                    )
                }
            };
            let captured = match (&m.reverse_key, m.expected_companion_rt_flow_session_id) {
                (None, 0) => None,
                (Some(tuple), expected) if expected != 0 => {
                    match Self::policy_key_from_tuple(tuple) {
                        Ok(key) => Some(key),
                        Err(err) => {
                            return (
                                Vec::new(),
                                false,
                                vec![format!("policy-batch-reverse-key:{err}")],
                            )
                        }
                    }
                }
                _ => {
                    return (
                        Vec::new(),
                        false,
                        vec!["policy-batch-companion-mismatch".to_string()],
                    )
                }
            };
            items.push(crate::afxdp::PolicyDeleteItem {
                key: forward,
                session_id: m.expected_rt_flow_session_id,
                forward_only,
                companion_session_id: m.expected_companion_rt_flow_session_id,
                captured_companion: captured,
            });
        }
        self.delete_policy_batch(&items)
    }

    /// #10512: one identity-conditional policy-delete micro-batch (plan §2.4:
    /// at most 64 matches, 128 gate keys). Shared HA state does not contain
    /// ordinary sessions, so the batch covers BOTH stores per match: a
    /// coordinator-side shared conditional remove plus a fenced worker
    /// remove envelope, under ONE all-keys gate lease, with one probe
    /// envelope and token-authorized repair per touched tuple.
    ///
    /// Phases, uniform (no short-circuit): acquire ALL keys + Finalizing →
    /// fenced remove envelope → shared conditional removes → probe envelope
    /// (+1 retry) → token-authorized repair → release. No SessionTable
    /// mutation precedes acquisition: a lease failure aborts with zero
    /// mutations. A remove abort cancels every queued fence, completes the
    /// shared half (quiesce — infallible, still fenced, so no zombie
    /// authority survives the failed batch), attempts one best-effort fenced
    /// repair, then fails loud. Any fan-out, lease, or mirror failure aborts
    /// the WHOLE batch with `complete=false` (the caller answers `ok=false`):
    /// outcomes are valid only on `(ok, complete)`.
    ///
    /// Dead workers: the remove fan-out fails on them (a panic during commit
    /// fails loud — revocation must not silently succeed alongside one),
    /// while the probe skips them (diagnostic only): dead tables die with
    /// their threads (no Arc<SessionTable> exists anywhere), so live-only
    /// evidence is complete and repair attempts stay sound.
    pub(in crate::afxdp) fn delete_policy_batch(
        &self,
        items: &[crate::afxdp::PolicyDeleteItem],
    ) -> (Vec<crate::afxdp::SyncedDeleteOutcome>, bool, Vec<String>) {
        use crate::afxdp::SyncedDeleteOutcome;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};
        const FANOUT_TIMEOUT: Duration = Duration::from_millis(250);

        if items.is_empty() {
            return (Vec::new(), true, Vec::new());
        }
        // Plan §2.4 caps, enforced before gate acquisition (Go packs under
        // them; this is defense against a corrupt or hostile sender).
        let key_count: usize = items
            .iter()
            .map(|item| 1 + usize::from(item.captured_companion.is_some()))
            .sum();
        if items.len() > 64 || key_count > 128 {
            return (
                Vec::new(),
                false,
                vec![format!(
                    "policy-batch-over-cap:{}:{}",
                    items.len(),
                    key_count
                )],
            );
        }

        let shared_removed =
            |outcome: &SyncedDeleteOutcome| outcome.shared_removed();

        // Lease ALL of the batch's keys together (plan §2.4 all-keys lease),
        // before ANY SessionTable mutation: a lease failure then aborts with
        // zero mutations (the liveness gate above is read-only). Uniform
        // phases — no short-circuit — so every ordering stays fenced.
        let mut lease_keys: Vec<SessionKey> = Vec::new();
        for item in items {
            lease_keys.push(item.key.clone());
            if let Some(companion) = item.captured_companion.as_ref() {
                lease_keys.push(companion.clone());
            }
        }
        let lease = match crate::afxdp::bpf_map::global_tuple_gate().acquire_lease(lease_keys) {
            Ok(lease) => lease,
            Err(err) => {
                eprintln!("xpf-ha: policy batch lease refused: {err}");
                return (
                    Vec::new(),
                    false,
                    vec![format!("policy-batch-lease-refused:{err}")],
                );
            }
        };
        if lease.begin_finalizing().is_err() {
            eprintln!("xpf-ha: policy batch lease busy at finalizing");
            drop(lease);
            return (
                Vec::new(),
                false,
                vec!["policy-batch-lease-busy".to_string()],
            );
        }
        // Hold clock starts at Finalizing: what the observer measures is the
        // fenced window (remove + shared + probe + repair), not acquisition.
        let lease_since = Instant::now();

        // Phase 2: fenced remove envelope. Each worker's command carries its
        // OWN fence mutex: workers tear down in parallel (the plan's parallel
        // envelopes — never W×64 serialized), while cancel validation stays
        // atomic with each worker's mutations. On ANY fan-out failure every
        // queued fence is cancelled in fan-out order — validation atomic with
        // the mutations — then the lease drops and the batch fails. No drain:
        // post-return mutation is impossible by construction, not by timing.
        // Lock order is always fan-out (worker-id) order, and no worker ever
        // holds more than its own fence: no cycle exists.
        let mut remove_fences: Vec<std::sync::Arc<std::sync::Mutex<crate::afxdp::PolicyDeleteBatchReport>>> =
            Vec::new();
        let mut applied_slots: Vec<std::sync::Arc<std::sync::Mutex<Vec<bool>>>> = Vec::new();
        // Phase-2 handoff: ONE intent vec per batch, shared across workers
        // (each arm pushes inside its fence scope — see the variant doc).
        let remove_intents: std::sync::Arc<
            std::sync::Mutex<Vec<crate::afxdp::DeferredRedirectDelete>>,
        > = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let remove_pending = std::sync::Arc::new(AtomicUsize::new(0));
        let mut remove_failed = false;
        let records = self.workers.load();
        for (worker_id, record) in records.iter() {
            if record.is_dead() {
                remove_failed = true;
                eprintln!("xpf-ha: policy batch remove worker-{worker_id}: dead");
                continue;
            }
            let fence = std::sync::Arc::new(std::sync::Mutex::new(
                crate::afxdp::PolicyDeleteBatchReport {
                    cancelled: false,
                    partial: vec![false; items.len()],
                    refused: vec![false; items.len()],
                },
            ));
            remove_fences.push(std::sync::Arc::clone(&fence));
            let slot = std::sync::Arc::new(std::sync::Mutex::new(vec![false; items.len()]));
            applied_slots.push(std::sync::Arc::clone(&slot));
            let command = crate::afxdp::WorkerCommand::DeletePolicyBatch {
                items: items.to_vec(),
                applied: slot,
                pending: std::sync::Arc::clone(&remove_pending),
                report: fence,
                intents: std::sync::Arc::clone(&remove_intents),
            };
            let mut queue = crate::afxdp::worker_queue::lock_recover(&record.handle.commands);
            remove_pending.fetch_add(1, Ordering::Release);
            if !crate::afxdp::worker_queue::push_bounded(&mut queue, command) {
                remove_pending.fetch_sub(1, Ordering::AcqRel);
                remove_failed = true;
                eprintln!("xpf-ha: policy batch remove worker-{worker_id}: queue-full");
            }
        }
        drop(records);
        if remove_pending.load(Ordering::Acquire) != 0 {
            let deadline = Instant::now() + FANOUT_TIMEOUT;
            while remove_pending.load(Ordering::Acquire) != 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        if remove_pending.load(Ordering::Acquire) != 0 {
            remove_failed = true;
            eprintln!(
                "xpf-ha: policy batch remove: worker-ack-timeout:{}",
                remove_pending.load(Ordering::Acquire)
            );
        }
        // Phase-2 failure verdict (default: fan-out abort): set by the normal
        // phase-2 attempt below on failure so the abort sequence returns the
        // precise error. `&str`: all candidates are 'static; allocated once,
        // on the failure return only.
        let mut remove_error = "policy-batch-remove-aborted";
        // True once the normal path attempted phase 2 (success or failure):
        // the abort sequence skips its best-effort re-execution (deletes are
        // idempotent, but a second attempt is pure noise).
        let mut phase2_attempted = false;
        // Coordinator-owned phase 2, normal path: every worker acked, so
        // every intent is in hand (acks cover the fence-scoped stash).
        // Executed under the batch lease (dropped below after repair), which
        // serializes same-tuple installs — no replacement can land between
        // any worker's phase 1 and this execution, so no re-probe is needed.
        // On failure this sets flags and falls THROUGH into the abort
        // sequence below (shared quiesce + best-effort repair, then the
        // phase-2 verdict): returning directly would leave shared authority
        // contradicting already-removed worker state plus ghost mirrors.
        if !remove_failed {
            phase2_attempted = true;
            // Absent map degrades to fd -1 (repair sites do the same): the
            // registry retirement below MUST run even with no kernel map
            // bound (skipping would strand Worker claims for removed rows);
            // only the kernel write no-ops, exactly like the old worker path.
            let maps = self.bpf_maps.load();
            let fd = maps.session_map_fd.as_ref().map_or(-1, |fd| fd.fd);
            let stashed = remove_intents
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let map = crate::afxdp::bpf_map::SteeringMap {
                fd,
                owners: &self.steering_owners,
                holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
            };
            if !Self::execute_deferred_redirects(map, &lease, &stashed) {
                remove_error = "policy-batch-deferred-failed";
                remove_failed = true;
            }
        }
        if remove_failed {
            // Cancel every queued fence in fan-out order. Each worker's
            // in-flight section (table work ONLY — workers issue no BPF in
            // this path) completes before its flag lands, so every mutation
            // is either final pre-return or never happens. Redirect deletes
            // run coordinator-side below, from the in-hand intents.
            for fence in &remove_fences {
                fence
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .cancelled = true;
            }
            // Coordinator-owned phase 2, abort path: execute the in-hand
            // intents while still fenced/leased (every worker either pushed
            // before its fence landed or observes `cancelled` and pushes
            // nothing — the set is complete). Best-effort: the batch fails
            // regardless, but fewer ghost rows is live+consistent. Intentions
            // that never arrive belong to dead workers whose tables died
            // with their threads (stale rows self-heal via overwrite).
            // Skipped when the normal path already attempted it (success or
            // failure — re-execution is idempotent but pure noise).
            if !phase2_attempted {
                // fd -1 when unbound (see the normal path): retirement runs
                // regardless; only the kernel write no-ops.
                let maps = self.bpf_maps.load();
                let fd = maps.session_map_fd.as_ref().map_or(-1, |fd| fd.fd);
                let stashed = remove_intents
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let map = crate::afxdp::bpf_map::SteeringMap {
                    fd,
                    owners: &self.steering_owners,
                    holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
                };
                if !Self::execute_deferred_redirects(map, &lease, &stashed) {
                    eprintln!("xpf-ha: policy batch abort: deferred redirect execution failed");
                }
            }
            let applied_count: usize = applied_slots
                .iter()
                .map(|slot| {
                    slot.lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .iter()
                        .filter(|applied| **applied)
                        .count()
                })
                .sum();
            eprintln!("xpf-ha: policy batch remove aborted with {applied_count} worker removals");
            // Quiesce: complete the deterministic shared half now (infallible,
            // still fenced) so the abort leaves no zombie authority behind —
            // shared converges with the partial worker state instead of
            // contradicting it. Outcomes discarded: the batch fails regardless.
            let mut abort_worker_applied = vec![false; items.len()];
            for slot in &applied_slots {
                let applied = slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                for (index, did) in applied.iter().enumerate() {
                    abort_worker_applied[index] |= did;
                }
            }
            let _ = self.run_shared_policy_loop(items, Some(&abort_worker_applied));
            // Best-effort final repair while still fenced: removals may have
            // landed pre-cancel, and the mirror must not misrepresent live
            // survivors as ghost rows. Always attempted: dead workers are
            // skipped inside the probe (their tables died with their threads,
            // so live-only evidence is complete). Retried once like the
            // success path — a stall that clears still repairs. The batch
            // fails regardless — revocation is incomplete — but
            // live+consistent beats live+ghost.
            let mut bares: Vec<SessionKey> = Vec::new();
            for item in items {
                for key in std::iter::once(&item.key).chain(item.captured_companion.iter()) {
                    let mut bare = key.clone();
                    bare.routing_domain = 0;
                    bare.discriminator = Default::default();
                    if !bares.contains(&bare) {
                        bares.push(bare);
                    }
                }
            }
            if !bares.is_empty() {
                let found: std::sync::Arc<
                    std::sync::Mutex<Vec<Option<crate::afxdp::worker::SyncedSessionEntry>>>,
                > = std::sync::Arc::new(std::sync::Mutex::new(vec![None; bares.len()]));
                let mut probed = self.probe_policy_bares(&bares, &found).is_ok();
                if !probed {
                    probed = self.probe_policy_bares(&bares, &found).is_ok();
                }
                if probed {
                    let maps = self.bpf_maps.load();
                    let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
                    let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
                    let _ = self.repair_policy_bares(&lease, v4_fd, v6_fd, &bares, &found);
                }
            }
            self.record_policy_hold(lease_since);
            drop(lease);
            return (
                Vec::new(),
                false,
                vec![remove_error.to_string()],
            );
        }
        let mut worker_applied = vec![false; items.len()];
        let mut worker_partial = vec![false; items.len()];
        let mut worker_refused = vec![false; items.len()];
        for slot in &applied_slots {
            let applied = slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for (index, did) in applied.iter().enumerate() {
                worker_applied[index] |= did;
            }
        }
        for fence in &remove_fences {
            let report = fence
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for index in 0..items.len() {
                worker_partial[index] |= report.partial[index];
                worker_refused[index] |= report.refused[index];
            }
        }
        // Shared conditional removes, under the lease (same helper the abort
        // path uses to quiesce): no SessionTable mutation precedes
        // acquisition. Cannot fail (outcomes only, no transport).
        let shared_outcome = self.run_shared_policy_loop(items, Some(&worker_applied));

        // Probe + repair every tuple anything removed (shared or worker),
        // deduplicated: the lease above serializes same-tuple installs, so
        // each probe result is authoritative for its repair.
        let mut probe_bares: Vec<SessionKey> = Vec::new();
        for (index, item) in items.iter().enumerate() {
            if !shared_removed(&shared_outcome[index]) && !worker_applied[index] {
                continue;
            }
            for key in std::iter::once(&item.key).chain(item.captured_companion.iter()) {
                let mut bare = key.clone();
                bare.routing_domain = 0;
                bare.discriminator = Default::default();
                if !probe_bares.contains(&bare) {
                    probe_bares.push(bare);
                }
            }
        }
        // Probe + repair every tuple anything removed (shared or worker),
        // deduplicated: the lease serializes same-tuple installs, so each
        // probe result is authoritative for its repair. A first probe failure
        // retries once unconditionally — dead workers are skipped inside the
        // probe (their tables died with their threads), so only a live stall
        // can fail, and the probe is read-only, so retry-to-success is sound
        // (unlike remove, where a retry would only re-fence an
        // already-incomplete revocation).
        let probe_found: std::sync::Arc<
            std::sync::Mutex<Vec<Option<crate::afxdp::worker::SyncedSessionEntry>>>,
        > = std::sync::Arc::new(std::sync::Mutex::new(vec![None; probe_bares.len()]));
        let mut probed = probe_bares.is_empty()
            || self.probe_policy_bares(&probe_bares, &probe_found).is_ok();
        if !probed {
            probed = self.probe_policy_bares(&probe_bares, &probe_found).is_ok();
        }
        let mut mirror_ok = false;
        if probed {
            let maps = self.bpf_maps.load();
            let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
            let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
            mirror_ok = self.repair_policy_bares(&lease, v4_fd, v6_fd, &probe_bares, &probe_found);
        }
        self.record_policy_hold(lease_since);
        drop(lease);
        if !probed {
            return (
                Vec::new(),
                false,
                vec!["policy-batch-probe-aborted".to_string()],
            );
        }
        if !mirror_ok {
            return (
                Vec::new(),
                false,
                vec!["policy-batch-mirror-failed".to_string()],
            );
        }
        let outcomes = items
            .iter()
            .enumerate()
            .map(|(index, _)| {
                let applied =
                    shared_removed(&shared_outcome[index]) || worker_applied[index];
                let partial = matches!(
                    shared_outcome[index],
                    SyncedDeleteOutcome::PartialCompanion
                ) || worker_partial[index]
                    || (worker_refused[index] && applied);
                if applied {
                    if partial {
                        SyncedDeleteOutcome::PartialCompanion
                    } else {
                        SyncedDeleteOutcome::Applied
                    }
                } else if worker_refused[index]
                    || matches!(
                        shared_outcome[index],
                        SyncedDeleteOutcome::RefusedIdentity
                    )
                {
                    SyncedDeleteOutcome::RefusedIdentity
                } else {
                    SyncedDeleteOutcome::StaleForward
                }
            })
            .collect();
        (outcomes, true, Vec::new())
    }

    /// Record one Finalizing hold (`since` → now) into the batch observer
    /// (count, total, max). Called exactly once per leased batch, at every
    /// release site past finalizing — success and abort paths alike, so the
    /// average covers pathological holds too, not just clean ones.
    fn record_policy_hold(&self, since: std::time::Instant) {
        use std::sync::atomic::Ordering;
        let held_ns = since.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        self.sessions.policy_batch_count.fetch_add(1, Ordering::Relaxed);
        self.sessions
            .policy_batch_hold_ns
            .fetch_add(held_ns, Ordering::Relaxed);
        self.sessions
            .policy_batch_hold_max_ns
            .fetch_max(held_ns, Ordering::Relaxed);
    }

    /// Coordinator-owned phase 2: execute worker-collected redirect-delete
    /// intents. Called after phase-1 acks (normal) or after setting
    /// cancelled (abort) — always under the caller's Finalizing batch lease
    /// (the `&GateLease` parameter is the proof, mirroring
    /// `repair_policy_bares`). No re-probe: the lease serializes
    /// same-tuple installs, so no replacement can land between any phase 1
    /// and this execution. Each intent executes under ITS collecting
    /// worker's holder bit (claims are per-holder — Coordinator-holder
    /// execution would strand worker claims and skip every delete), AND
    /// under the Coordinator holder: #14840 — a synced session's rows are
    /// claimed twice, once by the coordinator at import and once by each
    /// worker that applied the upsert, so releasing only the worker bit
    /// leaves row(key) Remaining under Coordinator. The coordinator's
    /// shared half (`remove_shared_policy_item`) releases that claim for
    /// the entries it removes; this second execution covers intents for
    /// worker-local entries with no shared counterpart. Releasing a
    /// coordinator claim that does not exist is a no-op (Unregistered),
    /// so executing both holders is safe for purely local sessions.
    /// Every intent is mechanically verified against the lease before its
    /// execution — an uncovered intent is a caller bug that fails loud,
    /// never an unfenced delete. Returns false on any cover failure
    /// (attempts all intents, like the repair); BPF delete errors are
    /// fire-and-forget (pre-existing: the worker path never observed them
    /// either).
    pub(in crate::afxdp) fn execute_deferred_redirects(
        map: crate::afxdp::bpf_map::SteeringMap<'_>,
        lease: &crate::afxdp::bpf_map::GateLease,
        intents: &[crate::afxdp::DeferredRedirectDelete],
    ) -> bool {
        let mut ok = true;
        for intent in intents {
            if !lease.covers(&intent.key) {
                eprintln!("xpf-ha: policy batch deferred redirect for unleased tuple");
                ok = false;
                continue;
            }
            crate::afxdp::bpf_map::delete_session_map_redirect_for_session(
                crate::afxdp::bpf_map::SteeringMap {
                    holder: crate::afxdp::bpf_map::SteeringHolder::Worker(intent.worker_id),
                    ..map
                },
                &intent.key,
                intent.decision,
                &intent.metadata,
                intent.origin,
            );
            // #14840: also release the Coordinator claim (see above).
            crate::afxdp::bpf_map::delete_session_map_redirect_for_session(
                crate::afxdp::bpf_map::SteeringMap {
                    holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
                    ..map
                },
                &intent.key,
                intent.decision,
                &intent.metadata,
                intent.origin,
            );
        }
        ok
    }

    /// Run every match's shared conditional remove (lease-less: the caller
    /// holds the batch lease across the whole batch). Cannot fail — outcomes
    /// only, no transport — so both the success path and the abort path
    /// (quiesce: complete the deterministic shared half before the final
    /// probe+repair, leaving no zombie authority behind a failed batch) call
    /// it exactly once per batch.
    fn run_shared_policy_loop(
        &self,
        items: &[crate::afxdp::PolicyDeleteItem],
        worker_applied: Option<&[bool]>,
    ) -> Vec<crate::afxdp::SyncedDeleteOutcome> {
        items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let applied_on_worker = worker_applied
                    .and_then(|slice| slice.get(index).copied())
                    .unwrap_or(false);
                self.remove_shared_policy_item_with_worker_applied(
                    &item.key,
                    item.session_id,
                    item.companion_session_id,
                    item.captured_companion.as_ref(),
                    item.forward_only,
                    applied_on_worker,
                )
            })
            .collect()
    }

    /// One probe fan-out over `bares`, filling `found` (first reporter wins
    /// per slot; slots may already hold earlier-attempt survivors — state is
    /// stable under the batch lease, so reuse is sound). Dead workers are
    /// skipped (diagnostic only): their tables died with their threads, so
    /// live-only evidence is complete. `Ok` iff every live worker acked with
    /// no full queue.
    fn probe_policy_bares(
        &self,
        bares: &[SessionKey],
        found: &std::sync::Arc<std::sync::Mutex<Vec<Option<crate::afxdp::worker::SyncedSessionEntry>>>>,
    ) -> Result<(), String> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};
        let pending = std::sync::Arc::new(AtomicUsize::new(0));
        let records = self.workers.load();
        for (worker_id, record) in records.iter() {
            if record.is_dead() {
                // Dead tables are dropped with their threads (no Arc<SessionTable>
                // exists anywhere: thread-owned plain field), so a dead worker
                // holds nothing to probe. Skip (diagnostic only); live-only
                // evidence is complete by that proof.
                eprintln!("xpf-ha: policy batch probe worker-{worker_id}: dead, skipped");
                continue;
            }
            let command = crate::afxdp::WorkerCommand::ProbePolicyBatch {
                bares: bares.to_vec(),
                found: std::sync::Arc::clone(found),
                pending: std::sync::Arc::clone(&pending),
            };
            let mut queue = crate::afxdp::worker_queue::lock_recover(&record.handle.commands);
            pending.fetch_add(1, Ordering::Release);
            if !crate::afxdp::worker_queue::push_bounded(&mut queue, command) {
                pending.fetch_sub(1, Ordering::AcqRel);
                eprintln!("xpf-ha: policy batch probe worker-{worker_id}: queue-full");
                return Err(format!("worker-{worker_id}:queue-full"));
            }
        }
        drop(records);
        if pending.load(Ordering::Acquire) != 0 {
            let deadline = Instant::now() + Duration::from_millis(250);
            while pending.load(Ordering::Acquire) != 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        if pending.load(Ordering::Acquire) != 0 {
            let outstanding = pending.load(Ordering::Acquire);
            eprintln!("xpf-ha: policy batch probe: worker-ack-timeout:{outstanding}");
            return Err(format!("worker-ack-timeout:{outstanding}"));
        }
        Ok(())
    }

    /// Token-authorized repair for probed tuples, under the caller's
    /// Finalizing batch lease: a survivor anywhere (worker probe or a shared
    /// entry this batch did not remove) republishes; proven absence deletes
    /// the bare row. Either live value satisfies the mirror invariant (a
    /// tuple with any live session carries a LIVE tenant's value); the shared
    /// scan runs after the worker probe so it observes the freshest shared
    /// state. Every tuple is mechanically verified against the lease before
    /// its repair — an uncovered tuple is a caller bug that fails loud, never
    /// an unfenced repair. Returns false on any mirror-write failure.
    pub(super) fn repair_policy_bares(
        &self,
        lease: &crate::afxdp::bpf_map::GateLease,
        conntrack_v4_fd: std::os::unix::io::RawFd,
        conntrack_v6_fd: std::os::unix::io::RawFd,
        bares: &[SessionKey],
        found: &std::sync::Arc<std::sync::Mutex<Vec<Option<crate::afxdp::worker::SyncedSessionEntry>>>>,
    ) -> bool {
        let mut mirror_ok = true;
        for (tuple_index, bare) in bares.iter().enumerate() {
            if !lease.covers(bare) {
                eprintln!("xpf-ha: policy batch repair of unleased tuple");
                mirror_ok = false;
                continue;
            }
            let survivor = found
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(tuple_index)
                .cloned()
                .flatten()
                .or_else(|| {
                    crate::afxdp::shared_ops::find_shared_bare_tuple_survivor(
                        &self.sessions.synced,
                        &self.sessions.owner_rg_indexes,
                        bare,
                        None,
                    )
                });
            match survivor {
                Some(entry) => {
                    if !matches!(
                        self.publish_mirror_only(&entry),
                        crate::afxdp::bpf_map::ConntrackPublishResult::Written
                            | crate::afxdp::bpf_map::ConntrackPublishResult::IntentionallySkipped
                    ) {
                        mirror_ok = false;
                    }
                }
                None => {
                    if !crate::afxdp::bpf_map::delete_bpf_conntrack_entry_under_gate(
                        conntrack_v4_fd,
                        conntrack_v6_fd,
                        bare,
                    ) {
                        mirror_ok = false;
                    }
                }
            }
        }
        mirror_ok
    }

    /// #19420: O(MAX_POLICY_CAPTURES) TTL prune called from the 1 Hz status
    /// heartbeat so abandoned multi-page policy captures are reclaimed even if
    /// no further policy commits run.
    pub(crate) fn prune_expired_policy_captures(&self) {
        self.policy_captures
            .prune_expired_at(self.policy_captures.now_ns());
    }

    /// #19420: drop retained policy captures on coordinator teardown while
    /// keeping the token sequence strictly monotonic so pre-stop tokens can
    /// never alias later captures.
    pub(crate) fn clear_policy_captures(&self) {
        self.policy_captures.clear();
    }

    #[cfg(test)]
    pub(crate) const POLICY_CAPTURE_IDLE_TTL_NS: u64 =
        super::policy_capture::POLICY_CAPTURE_IDLE_TTL_NS;

    #[cfg(test)]
    pub(crate) fn policy_capture_count(&self) -> usize {
        self.policy_captures.active_len()
    }

    #[cfg(test)]
    pub(crate) fn test_advance_policy_clock_ns(&self, delta_ns: u64) {
        self.policy_captures.advance_clock_ns(delta_ns);
    }

    #[cfg(test)]
    pub(crate) fn test_finish_policy_page1_at(
        &self,
        rows: Vec<crate::protocol::SessionPolicyMatch>,
        errors: Vec<String>,
        complete: bool,
        now_ns: u64,
    ) -> (Vec<crate::protocol::SessionPolicyMatch>, bool, Vec<String>, String) {
        self.policy_captures
            .finish_initial_page_at(rows, errors, complete, now_ns)
    }

    #[cfg(test)]
    pub(crate) fn test_continue_policy_page_at(
        &self,
        token: &str,
        now_ns: u64,
    ) -> (Vec<crate::protocol::SessionPolicyMatch>, bool, Vec<String>, String) {
        self.policy_captures.continue_page_at(token, now_ns)
    }

    #[cfg(test)]
    pub(crate) fn test_prune_policy_captures_at(&self, now_ns: u64) {
        self.policy_captures.prune_expired_at(now_ns);
    }

    /// #10512: enumerate policy-tagged sessions from the helper-owned authority.
    /// The request is fanned out to every live worker because worker tables
    /// provide the creation/identity pair needed for conditional deletes. A
    /// matching shared synced row absent from worker-local results makes the
    /// READ incomplete: it cannot safely be returned as a delete candidate.
    pub(crate) fn list_sessions_by_policy(
        &self,
        request: &crate::protocol::SessionPolicyListRequest,
    ) -> (
        Vec<crate::protocol::SessionPolicyMatch>,
        bool,
        Vec<String>,
        String,
    ) {
        use std::collections::HashSet;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::{Duration, Instant};
        use crate::afxdp::POLICY_READ_CAPTURE_LIMIT as CAPTURE_LIMIT;

        const WORKER_ACK_WAIT: Duration = Duration::from_secs(1);
        let now_ns = self.policy_captures.now_ns();
        if !request.continuation.is_empty() {
            return self
                .policy_captures
                .continue_page_at(&request.continuation, now_ns);
        }
        self.policy_captures.prune_expired_at(now_ns);

        let wanted: HashSet<u32> =
            request.policy_ids.iter().copied().filter(|id| *id != 0).collect();
        if wanted.is_empty() {
            return (Vec::new(), true, Vec::new(), String::new());
        }
        let current_view = self.runtime.load();
        let current_forwarding = current_view.forwarding();
        let family_allowed = |family: u8| {
            request.families.is_empty()
                || request.families.iter().any(|candidate| *candidate == family)
        };
        let class_allowed = |is_reverse: bool| {
            request.classes.is_empty()
                || request.classes.iter().any(|class| {
                    (is_reverse && class == "reverse") || (!is_reverse && class == "forward")
                })
        };

        let collected = Arc::new(Mutex::new(crate::afxdp::PolicyReadCollector::default()));
        let overflow = Arc::new(AtomicBool::new(false));
        let errors = Arc::new(Mutex::new(Vec::new()));
        let pending = Arc::new(AtomicUsize::new(0));
        let mut complete = true;
        let mut queued = 0usize;
        let records = self.workers.load();
        for (worker_id, record) in records.iter() {
            if record.is_dead() {
                errors
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(format!("worker-{worker_id}:dead"));
                complete = false;
                continue;
            }
            let command = crate::afxdp::WorkerCommand::ListSessionsByPolicy {
                request: request.clone(),
                collected: Arc::clone(&collected),
                overflow: Arc::clone(&overflow),
                errors: Arc::clone(&errors),
                pending: Arc::clone(&pending),
            };
            let mut queue = crate::afxdp::worker_queue::lock_recover(&record.handle.commands);
            // Reserve the acknowledgement before enqueueing: a worker can
            // consume a command immediately after the queue lock is released.
            pending.fetch_add(1, Ordering::Release);
            if crate::afxdp::worker_queue::push_bounded(&mut queue, command) {
                queued += 1;
            } else {
                pending.fetch_sub(1, Ordering::AcqRel);
                errors
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(format!("worker-{worker_id}:queue-full"));
                complete = false;
            }
        }
        drop(records);

        // A bounded wait still prevents dead workers holding the control
        // request, while allowing a queued worker to run under contention.
        let deadline = Instant::now() + WORKER_ACK_WAIT;
        while pending.load(Ordering::Acquire) != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        if pending.load(Ordering::Acquire) != 0 {
            errors
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(format!(
                    "worker-ack-timeout:{}",
                    pending.load(Ordering::Acquire)
                ));
            complete = false;
        }
        if queued == 0 {
            complete = false;
            errors
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push("worker-local-scan-unavailable".to_string());
        }

        // Rows arrive deduplicated and capped: workers admitted through the
        // shared collector during the scan (no post-clone dedup/truncate, no
        // O(W×sessions) transient). Move them out (no clone) plus the
        // overflow verdict.
        let mut collector = collected
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // #18792: under lazy synced-session materialization, peer-synced and
        // respawn-preserved sessions live in `ShardedSharedSessions` with zero
        // worker-local copies until a packet hits. After collecting worker rows,
        // walk `self.sessions.synced` shard-by-shard to admit any uncovered
        // matching rows using their `created_ns` and companion identity so
        // policy revocation covers both materialized and un-materialized rows
        // completely without returning `shared-synced-map-uncovered`.
        let mut shared_candidates: Vec<(SyncedSessionEntry, u32)> = Vec::new();
        let mut shared_errors: Vec<String> = Vec::new();
        if !(request.mode == "legacy" && request.before_secs.is_none()) {
            self.sessions.synced.for_each_shard(|_, shard| {
                for entry in shard.values() {
                    if !family_allowed(policy_wire_family(entry.key.addr_family))
                        || !class_allowed(entry.metadata.is_reverse)
                    {
                        continue;
                    }
                    let Some(policy_id) = crate::afxdp::session_glue::policy_id_for_list_request(
                        current_forwarding,
                        &entry.metadata,
                        entry.origin,
                        &request.mode,
                    ) else {
                        continue;
                    };
                    if !wanted.contains(&policy_id) {
                        continue;
                    }
                    if request.mode == "legacy"
                        && request
                            .before_secs
                            .map(|before| {
                                before != 0 && entry.created_ns / 1_000_000_000 > before
                            })
                            .unwrap_or(true)
                    {
                        continue;
                    }
                    if entry.session_id == 0 {
                        if !collector.contains_identity(&entry.key, 0) {
                            shared_errors.push(format!(
                                "identity-missing:{}:{}",
                                entry.key.src_ip, entry.key.dst_ip
                            ));
                        }
                        continue;
                    }
                    if overflow.load(Ordering::Acquire) {
                        break;
                    }
                    if collector.reserve(overflow.as_ref(), entry.key.clone(), entry.session_id) {
                        shared_candidates.push((entry.clone(), policy_id));
                    }
                }
            });
            for (entry, policy_id) in shared_candidates {
                let Some(mut row) = policy_match_from_parts(
                    &entry.key,
                    &entry.metadata,
                    entry.decision.nat,
                    entry.session_id,
                    entry.created_ns,
                ) else {
                    shared_errors.push("unsupported-address-family".to_string());
                    continue;
                };
                row.policy_id = policy_id;
                if !entry.metadata.is_reverse {
                    let companion_key =
                        crate::session::reverse_session_key(&entry.key, entry.decision.nat);
                    if let Some(companion) = self.sessions.synced.get_cloned(&companion_key) {
                        if companion.session_id == 0 {
                            shared_errors.push(format!(
                                "companion-identity-missing:{}:{}",
                                entry.key.src_ip, entry.key.dst_ip
                            ));
                            continue;
                        }
                        row.reverse_key = policy_tuple_from_key(&companion_key);
                        if row.reverse_key.is_none() {
                            shared_errors.push("unsupported-companion-family".to_string());
                            continue;
                        }
                        row.expected_companion_rt_flow_session_id = companion.session_id;
                    }
                }
                collector.push(row);
            }
        }
        let mut rows = collector.take_rows();
        let overflowed = collector.overflowed();
        drop(collector);
        let mut all_errors = errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !shared_errors.is_empty() {
            all_errors.extend(shared_errors);
            complete = false;
        }

        if request.mode == "legacy" && request.before_secs.is_none() {
            all_errors.push("legacy-before-secs-missing".to_string());
            complete = false;
        }
        if overflowed || rows.len() > CAPTURE_LIMIT {
            // overflowed: the admission cap tripped during collection
            // (authoritative). The length check is defense-in-depth (reserve
            // accounting can only skew via an arm bug, caught by debug_assert
            // in tests).
            rows.truncate(CAPTURE_LIMIT);
            all_errors.push("capture-limit".to_string());
            complete = false;
        }
        let insert_now_ns = self.policy_captures.now_ns();
        self.policy_captures
            .finish_initial_page_at(rows, all_errors, complete, insert_now_ns)
    }

    /// #9629: the operator-facing HA status for one RG, read lock-free.
    ///
    /// Single-entry `Coordinator::ha_groups()` over the shared `rg_runtime`
    /// cell: the off-lock `update_ha_state` path (and its contention cell)
    /// observes refreshes through the handle without taking the snapshot
    /// mutex. `forwarding_active` is evaluated at call time, exactly as the
    /// coordinator shape does.
    pub(crate) fn ha_group_status(&self, rg_id: i32) -> Option<crate::HAGroupStatus> {
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        self.rg_runtime.load().get(&rg_id).map(|runtime| {
            let (lease_state, lease_until) = match runtime.lease {
                crate::afxdp::HAForwardingLease::Inactive => ("inactive".to_string(), 0),
                crate::afxdp::HAForwardingLease::ActiveUntil(until) => {
                    ("active".to_string(), until)
                }
            };
            crate::HAGroupStatus {
                rg_id,
                active: runtime.active,
                watchdog_timestamp: runtime.watchdog_timestamp,
                forwarding_active: runtime.is_forwarding_active(now_secs),
                lease_state,
                lease_until,
            }
        })
    }

    /// #9629: lease-only HA refresh over the shared `rg_runtime` cell, for the
    /// session socket. Never takes `ServerState`; serializes against the locked
    /// path via `ha_mutex` (lock-first: acquired BEFORE the `rg_runtime` load,
    /// held through every decision and the store).
    ///
    /// Contract build-map-then-diff-then-maybe-store: the incoming map last-wins
    /// (exactly like the locked insert loop) is built BEFORE the lock (local
    /// input parsing, no shared state); under the hold: incoming empty →
    /// NeedsLock (CLEAR owned by main); stored empty + any nonempty incoming
    /// → NeedsLock (watchdog must never create inventory — CLEAR-undo race);
    /// stored nonempty: key-set inequality → NeedsLock (join/leave); match
    /// (including EXPIRED stored-active with matching fresh heartbeat,
    /// #14943: resurrected with a lease minted from the incoming watchdog,
    /// exactly as the locked path would) → fresh `active_lease_until` from
    /// incoming watchdog; mismatch + stored active + VALID lease → fresh
    /// lease for STORED active/watchdog (liveness only, ownership stays);
    /// mismatch + stored inactive (activation pending, #16382) → NeedsLock
    /// for the WHOLE set (an activation is published only by the locked
    /// path; storing a mixed set would let a later tick launder the
    /// pending activation into a match-arm mint); mismatch + EXPIRED
    /// stored-active → keep stored (owned by main — an expired lease is
    /// never resurrected against a demotion/removal intent); zero
    /// refreshed → NeedsLock (pure no-op never recorded as publish),
    /// else store + Served(count). Never
    /// changes active flags or membership off-lock.
    pub(crate) fn try_refresh_ha_leases(
        &self,
        groups: &[crate::HAGroupStatus],
    ) -> HaRefreshOutcome {
        // Incoming map last-wins, before the lock (local build, no shared
        // state, keeps the µs hold minimal). Duplicates resolve exactly like
        // the locked-path insert loop (`state.insert` overwrites).
        let mut incoming: std::collections::BTreeMap<i32, (bool, u64)> =
            std::collections::BTreeMap::new();
        for group in groups {
            incoming.insert(group.rg_id, (group.active, group.watchdog_timestamp));
        }
        #[cfg(test)]
        {
            let attempt = self
                .ha_refresh_attempt
                .lock()
                .expect("HA refresh test hook lock")
                .as_ref()
                .cloned();
            if let Some(sender) = attempt {
                sender.send(()).expect("signal HA refresh mutex attempt");
            }
            let proceed = self
                .ha_refresh_proceed
                .lock()
                .expect("HA refresh proceed hook lock")
                .take();
            if let Some(receiver) = proceed {
                receiver
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("proceed HA refresh mutex attempt");
            }
        }
        // Lock FIRST, before the load — a transition landing between a pre-lock
        // decision and the store would recreate the stale-overwrite race this
        // mutex exists to close.
        let _held = lock_ha_recover(&self.ha_mutex);
        #[cfg(test)]
        {
            if let Some(sender) = self
                .ha_refresh_acquired
                .lock()
                .expect("HA refresh acquired hook lock")
                .take()
            {
                sender
                    .send(())
                    .expect("signal HA refresh mutex acquisition");
            }
            if let Some(receiver) = self
                .ha_refresh_acquired_proceed
                .lock()
                .expect("HA refresh acquired proceed hook lock")
                .take()
            {
                receiver
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("release HA refresh mutex acquisition");
            }
        }
        // Incoming empty is a CLEAR (standalone `clearHelperHAStateLocked` is
        // the only producer; `syncHAStateLocked` early-returns on empty).
        // Owned by the main path, never silently skipped or acked here.
        if incoming.is_empty() {
            return HaRefreshOutcome::NeedsLock;
        }
        let stored = self.rg_runtime.load();
        // Stored-empty check BEFORE key-set equality: with inventory creation
        // refused, ANY nonempty incoming on empty stored needs the main path
        // (transitions, joins AND first-inventory creation alike).
        // Stored empty + ANY nonempty incoming → NeedsLock: refuse inventory
        // creation on the refresh-only path. A standby watchdog snapshots
        // inactive inventory, a cluster→standalone apply then clears
        // successfully — and an outstanding session refresh arriving after the
        // clear must NOT restore the obsolete inventory (it would strand
        // standalone transit HAInactive until another clear/apply). The leaf
        // mutex serializes concurrent writers but cannot judge obsolescence,
        // so creation is owned exclusively by the main path. (An earlier
        // revision served stored-empty/all-inactive as side-effect-free; dual
        // review identified the CLEAR-undo race, hence this rule.)
        if stored.is_empty() {
            return HaRefreshOutcome::NeedsLock;
        }
        // Stored nonempty: membership must match exactly (join/leave owned by
        // main, with side effects).
        if stored.len() != incoming.len() || !stored.keys().eq(incoming.keys()) {
            return HaRefreshOutcome::NeedsLock;
        }
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        let mut state = std::collections::BTreeMap::new();
        let mut refreshed: usize = 0;
        for (rg_id, stored_runtime) in stored.iter() {
            let (incoming_active, incoming_watchdog) =
                incoming.get(rg_id).copied().unwrap_or((false, 0));
            // Key-sets equal, so `get` cannot miss; the fallback is
            // unreachable (kept to avoid `expect` inside the hold).
            if stored_runtime.active == incoming_active {
                // Match: full refresh from incoming (exactly like locked).
                // #14943: an EXPIRED stored-active with a matching fresh
                // heartbeat (incoming active) is resurrected here — the
                // heartbeat itself is the fresh receipt, and the locked
                // path would mint the identical lease from the identical
                // inputs, so forcing NeedsLock only added a control-socket
                // round-trip the watchdog treats as throttle-success (no
                // retry), stranding the runtime expired forever (#14300).
                // Demotion safety is preserved by construction: Go
                // overlays any demotion/removal intent as inactive
                // (haWatchdogGroupsLocked), so a matching active incoming
                // can only arrive when no such intent exists; the
                // mismatch-expired arm below still never resurrects.
                state.insert(
                    *rg_id,
                    crate::afxdp::HAGroupRuntime {
                        active: incoming_active,
                        watchdog_timestamp: incoming_watchdog,
                        lease: if incoming_active {
                            crate::afxdp::HAGroupRuntime::active_lease_until(
                                incoming_watchdog,
                                now_secs,
                            )
                        } else {
                            crate::afxdp::HAForwardingLease::Inactive
                        },
                    },
                );
                refreshed += 1;
            } else if stored_runtime.active {
                // Mismatch, stored active (demotion pending, blocked on main):
                // mint a fresh receipt-anchored lease for STORED ownership —
                // but ONLY while the stored lease is still valid. An already
                // EXPIRED stored-active is never resurrected (fail-closed):
                // the demotion it was waiting on may have partially landed
                // elsewhere, and minting on a dead lease would re-arm
                // forwarding for an owner the control plane already dropped.
                //
                // Each receipt extends stored ownership by at most 11s wall
                // (the ~12s dual-active bound for one receipt). A continuously
                // renewed stale ownership can remain active until authoritative
                // demotion or bounded recovery finally lands; this path does
                // not promise an absolute wall-clock cap across such renewals.
                // The expired-stored-active check above is unconditional:
                // expired ownership is never resurrected.
                if stored_runtime.is_forwarding_active(now_secs) {
                    state.insert(
                        *rg_id,
                        crate::afxdp::HAGroupRuntime {
                            active: true,
                            watchdog_timestamp: stored_runtime.watchdog_timestamp,
                            lease: crate::afxdp::HAGroupRuntime::active_lease_until(
                                stored_runtime.watchdog_timestamp,
                                now_secs,
                            ),
                        },
                    );
                    refreshed += 1;
                } else {
                    state.insert(*rg_id, *stored_runtime);
                }
            } else {
                // Mismatch, stored inactive (activation pending): keep stored
                // untouched (no mint — inactive stays `Inactive`). Owned by
                // main with side effects; not counted as refreshed.
                //
                // #16382: the whole-set store below would otherwise LAUNDER
                // this pending activation: a sibling RG's match refreshed
                // the set, the store published, and the NEXT watchdog tick
                // read stored==incoming(active) — so its match arm re-minted
                // the lease WITHOUT the locked path's transition ever
                // landing (no epoch bump, no RefreshOwnerRGS, no prewarm),
                // and the servicing workers' fresh forwarding-active set
                // stayed empty for seconds at the failover instant while
                // the status view already read active. An activation must
                // be published ONLY by the locked path; while any RG in
                // the set is activation-pending, this refresh is not
                // servable at all — NeedsLock routes the set to main,
                // whose retry publishes the transition with side effects
                // (the watchdog treats NeedsLock as throttle-success only
                // for the set it attempted; the reconcile/UpdateRGActive
                // retry is the activation's owner, exactly as for the
                // pure-activation case refreshed==0 already routes).
                return HaRefreshOutcome::NeedsLock;
            }
        }
        if refreshed == 0 {
            // Pure no-op (every RG mismatch stored-inactive, e.g. single-RG
            // activation pending): never record as publish. Main owns it.
            return HaRefreshOutcome::NeedsLock;
        }
        // #19994: propagate refreshed HA leases to the live L2 runtime mirror
        // under `ha_mutex` alongside `rg_runtime.store`, so bridge domains with
        // RETH members never go HaInactive ~10 s after the last locked publish.
        let l2_groups = super::state::build_l2_ha_group_leases(&state);
        self.rg_runtime.store(Arc::new(state));
        self.runtime
            .load()
            .forwarding()
            .l2_runtime
            .set_ha_groups(l2_groups);
        HaRefreshOutcome::Served(refreshed)
    }

    /// #9629 test seam: share the HA leaf mutex with a test that must hold it
    /// across a fast-path call (race-closer serialization cell). The field is
    /// `pub(in crate::afxdp)`; `server/tests` is outside `afxdp`.
    #[cfg(test)]
    pub(crate) fn ha_mutex_for_test(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.ha_mutex)
    }

    /// #7160 (#2387): count one import refused for an unresolvable routing
    /// domain. Separate from the refusal itself because the refusal is decided
    /// by the caller, which knows whether it is an upsert or a delete.
    pub(crate) fn note_unknown_routing_domain_import(&self) {
        self.sessions
            .import_unknown_routing_domain
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// #10720 F4: count peer-synced imports refused for an incomplete key.
    pub(crate) fn note_incomplete_synced_key_import(&self) {
        self.sessions
            .import_incomplete_key
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl SessionDomainView<'_> {
    /// The domain handle this view was taken from, for the verbs that do not
    /// read forwarding.
    #[inline]
    pub(crate) fn domain(&self) -> &SessionDomain {
        self.domain
    }

    /// #7160 (#2387): resolve a synced session's routing domain from the #7095
    /// cluster-stable ingress identity, against the PUBLISHED forwarding.
    ///
    /// Delegates to the shared free function, so this and
    /// `Coordinator::synced_routing_domain` cannot drift — the only difference
    /// between them is which `ForwardingState` they read.
    pub(crate) fn synced_routing_domain(
        &self,
        ingress_ifindex: i32,
        ingress_vlan_id: u16,
    ) -> Option<u32> {
        crate::afxdp::coordinator::synced_routing_domain_in(
            self.view.forwarding(),
            ingress_ifindex,
            ingress_vlan_id,
        )
    }

    /// The configured non-default routing domains. Same single-sourcing note.
    pub(crate) fn routing_domains(&self) -> Vec<u32> {
        crate::afxdp::coordinator::configured_routing_domains(self.view.forwarding())
    }

    /// #919: zone name -> ID, for translating a legacy peer's
    /// `SessionSyncRequest.ingress_zone` string when it does not populate the
    /// ID fields.
    pub(crate) fn zone_name_to_id(&self) -> &FxHashMap<String, u32> {
        &self.view.forwarding().zone_name_to_id
    }
    pub(crate) fn publish_mirror_only(
        &self,
        entry: &crate::afxdp::worker::SyncedSessionEntry,
    ) -> Result<(), &'static str> {
        let _lease = crate::afxdp::bpf_map::global_tuple_gate()
            .acquire_lease([entry.key.clone()])
            .map_err(|_| "gate-busy")?;
        match self.domain.publish_mirror_only(entry) {
            crate::afxdp::bpf_map::ConntrackPublishResult::Written
            | crate::afxdp::bpf_map::ConntrackPublishResult::IntentionallySkipped => Ok(()),
            crate::afxdp::bpf_map::ConntrackPublishResult::GateBusy => Err("gate-busy"),
            crate::afxdp::bpf_map::ConntrackPublishResult::KernelError => {
                Err("mirror-write-failed")
            }
            crate::afxdp::bpf_map::ConntrackPublishResult::NoMap => {
                Err("mirror-map-unavailable")
            }
        }
    }
}

#[cfg(test)]
mod session_domain_tests_7209 {
    use crate::afxdp::Coordinator;
    use std::sync::atomic::Ordering;

    /// THE SHARING PROPERTY, and the whole reason the handle may be cached.
    ///
    /// `lifecycle.rs` clones ONE handle at startup and gives it to the session
    /// thread for the process's life. That is only sound if the handle tracks
    /// the live channel rather than freezing a snapshot of it — every later
    /// `apply_snapshot` publishes a new forwarding, and an import resolving
    /// zones against startup state would file sessions under identities that no
    /// longer exist.
    ///
    /// FAIL-ON-REVERT: build `SessionDomain` from `runtime.load_full()` (a
    /// snapshot) instead of `runtime_reader()` (the channel) and this reds. It
    /// is the difference the type is FOR, and nothing else in the tree would
    /// notice it — every other cell publishes before it reads.
    #[test]
    fn session_domain_observes_later_publishes_7209() {
        let mut coordinator = Coordinator::new();
        // Taken BEFORE the publish, exactly as the session thread takes it
        // before the first apply_snapshot.
        let domain = coordinator.session_domain().clone();
        assert!(
            domain.view().zone_name_to_id().is_empty(),
            "fixture: nothing is published yet, or the assertion below cannot \
             distinguish a tracking handle from a frozen one"
        );

        let mut forwarding = super::ForwardingState::default();
        forwarding.zone_name_to_id.insert("trust".to_string(), 7);
        coordinator.set_forwarding_for_test(forwarding);

        assert_eq!(
            domain.view().zone_name_to_id().get("trust").copied(),
            Some(7),
            "the handle must observe a publish made AFTER it was cloned. A \
             snapshot-holding handle would resolve every import against startup \
             state for the life of the process"
        );
    }

    /// THE TEST SEAM ITSELF, bound directly rather than through an import.
    ///
    /// Several cells set `synced_import_cap_override` on the `Coordinator` and
    /// then drive an import. Once the import moved to this handle, a COPIED
    /// `usize` would leave the handle reading 0 and those cells would be
    /// measuring the production formula instead of the override they installed.
    ///
    /// I expected them to pass silently under that mutation and wrote this cell
    /// to be the only thing that caught it. MEASURED, THEY DO NOT: wiring the
    /// handle to a fresh cell leaves the override at 0, so the imports use the
    /// production ceiling instead of the tiny test ceiling and the boundary
    /// expectations fail. The tests are more robust than the argument for this
    /// cell was.
    ///
    /// It earns its place on DIAGNOSIS rather than detection. Those four fail
    /// with "an import that should have been rejected was accepted", which
    /// points at the import logic; this one fails saying the override did not
    /// reach the handle, which is where the defect actually is.
    ///
    /// FAIL-ON-REVERT: construct the handle with a fresh
    /// `Arc<AtomicUsize>` instead of the coordinator's, and this reds.
    #[test]
    fn the_import_cap_override_reaches_the_session_domain_7209() {
        let coordinator = Coordinator::new();
        coordinator
            .synced_import_cap_override
            .store(3, Ordering::Relaxed);
        assert_eq!(
            coordinator.session_domain().synced_import_cap_for(),
            9,
            "the override is a per-table local-admission ceiling and the cap \
             includes N local rows plus 2N imported forward/reverse rows, so \
             3 must arrive as 9. A different result means the handle failed to \
             observe the shared override and used the production ceiling."
        );
    }

    /// P12-A (double-restart wedge): a stale in-flight epoch that lands
    /// first must not wedge the latch against the current generation —
    /// N+1 then N+2 both accepted (pre-fix N+2 was rejected forever).
    #[test]
    fn helper_epoch_double_restart_readopts_10583() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        assert!(domain.accepts_helper_epoch(8), "stale-first N+1 lands");
        assert!(
            domain.accepts_helper_epoch(9),
            "current N+2 must re-adopt, not wedge"
        );
        assert!(domain.accepts_helper_epoch(9), "adopted epoch is stable");
    }

    /// P12-B (single-restart control): first latch + idempotent re-accept.
    #[test]
    fn helper_epoch_single_restart_latches_10583() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        assert!(domain.accepts_helper_epoch(8), "first latch accepts");
        assert!(domain.accepts_helper_epoch(8), "same epoch re-accepts");
    }

    /// P12-C (stale-rejected control): anything older than adopted fails.
    #[test]
    fn helper_epoch_older_rejected_after_adopt_10583() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        assert!(domain.accepts_helper_epoch(9));
        assert!(
            !domain.accepts_helper_epoch(8),
            "older-than-adopted must be rejected"
        );
        assert!(
            !domain.accepts_helper_epoch(1),
            "much older must be rejected"
        );
    }

    /// P12-F (epoch-0 bypass): legacy/unstamped requests always pass
    /// and never disturb the latch.
    #[test]
    fn helper_epoch_zero_bypasses_10583() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        assert!(domain.accepts_helper_epoch(0), "zero bypasses on fresh latch");
        assert!(domain.accepts_helper_epoch(9));
        assert!(domain.accepts_helper_epoch(0), "zero bypasses after adopt");
        assert!(
            domain.accepts_helper_epoch(9),
            "adopted epoch survives zero bypasses"
        );
        assert!(
            !domain.accepts_helper_epoch(8),
            "zero bypass must not reset the latch"
        );
    }

    /// #13708 (D16-03): a key held by an uncompleted lease is in flight.
    /// A concurrent begin for the same key must be refused — with
    /// "operation-id-reused" when the mutation id differs (the reuse
    /// guard must not be bypassable by racing the first execution)
    /// and "operation-in-flight" for the exact same triple — never
    /// handed a second lease that executes the mutation twice.
    ///
    /// FAIL-ON-REVERT: drop the `in_flight` check in
    /// `helper_mutation_begin` and both refusals below become a second
    /// `Proceed` lease.
    #[test]
    fn helper_mutation_begin_refuses_concurrent_duplicate_13708() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        let first = match domain.helper_mutation_begin(7, "op-1", "mut-A") {
            Ok(super::HelperMutationBegin::Proceed(lease)) => lease,
            Ok(super::HelperMutationBegin::Replay(_)) => {
                panic!("a fresh key must proceed, not replay")
            }
            Err(reason) => panic!("a fresh key must proceed, got Err({reason})"),
        };
        match domain.helper_mutation_begin(7, "op-1", "mut-A") {
            Err("operation-in-flight") => {}
            Err(reason) => {
                panic!("same triple in flight must be operation-in-flight, got Err({reason})")
            }
            Ok(super::HelperMutationBegin::Replay(_)) => {
                panic!("an in-flight op has no outcome to replay yet")
            }
            Ok(super::HelperMutationBegin::Proceed(_)) => {
                panic!("a concurrent duplicate must not receive a second lease")
            }
        }
        match domain.helper_mutation_begin(7, "op-1", "mut-B") {
            Err("operation-id-reused") => {}
            Err(reason) => {
                panic!("different mutation id in flight must be operation-id-reused, got Err({reason})")
            }
            Ok(_) => {
                panic!("a concurrent different-mutation begin must not proceed or replay")
            }
        }
        // A different operation id is a distinct mutation and proceeds.
        match domain.helper_mutation_begin(7, "op-2", "mut-A") {
            Ok(super::HelperMutationBegin::Proceed(_lease)) => {}
            Ok(super::HelperMutationBegin::Replay(_)) => {
                panic!("a distinct operation id must proceed, not replay")
            }
            Err(reason) => panic!("a distinct operation id must proceed, got Err({reason})"),
        }
        // Dropping the lease uncompleted releases the mark: the failed
        // op stays retryable under the same ids.
        drop(first);
        let retry = match domain.helper_mutation_begin(7, "op-1", "mut-A") {
            Ok(super::HelperMutationBegin::Proceed(lease)) => lease,
            Ok(super::HelperMutationBegin::Replay(_)) => {
                panic!("an uncompleted op recorded no outcome to replay")
            }
            Err(reason) => {
                panic!("a dropped lease must release its key for retry, got Err({reason})")
            }
        };
        // Completing records the outcome: the exact triple replays and
        // a different mutation id under the same operation id is still
        // refused, exactly as before this fix.
        retry.complete(super::HelperMutationOutcome {
            ok: true,
            ..Default::default()
        });
        match domain.helper_mutation_begin(7, "op-1", "mut-A") {
            Ok(super::HelperMutationBegin::Replay(outcome)) => assert!(outcome.ok),
            Ok(super::HelperMutationBegin::Proceed(_)) => {
                panic!("a completed triple must replay, not re-execute")
            }
            Err(reason) => panic!("a completed triple must replay, got Err({reason})"),
        }
        match domain.helper_mutation_begin(7, "op-1", "mut-B") {
            Err("operation-id-reused") => {}
            Err(reason) => {
                panic!("completed op with different mutation id must be operation-id-reused, got Err({reason})")
            }
            Ok(_) => panic!("a completed op must not re-execute under a new mutation id"),
        }
    }
    const HELPER_MUTATION_CAPACITY: usize = super::HELPER_MUTATION_CAPACITY;

    fn seed_helper_mutation_store(
        domain: &super::SessionDomain,
        first: [(u64, &str, u64); 3],
        in_flight: &[&str],
        all_in_flight: bool,
    ) {
        let mut store = domain
            .helper_mutations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for index in 0..HELPER_MUTATION_CAPACITY {
            let (epoch, operation_id, last_used) = if index < first.len() {
                first[index]
            } else {
                (10, "", 100 + index as u64)
            };
            let operation_id = if operation_id.is_empty() {
                format!("padding-{index}")
            } else {
                operation_id.to_string()
            };
            let key = (epoch, operation_id.clone());
            let mutation_id = format!("mutation-{operation_id}");
            let is_in_flight =
                all_in_flight || in_flight.contains(&operation_id.as_str());
            let eviction_id = index as u64;
            store.used_eviction_ids.insert(eviction_id);
            if is_in_flight {
                store.in_flight.insert(key.clone(), mutation_id.clone());
            } else {
                store.eviction.insert((epoch, 0, last_used, eviction_id), key.clone());
            }
            store.records.insert(
                key,
                super::HelperMutationRecord {
                    mutation_id,
                    outcome: super::HelperMutationOutcome::default(),
                    last_used_era: 0,
                    last_used,
                    eviction_id,
                },
            );
        }
        store.seq = 20_000;
    }

    fn complete_helper_mutation(domain: &super::SessionDomain, epoch: u64, operation_id: &str) {
        let lease = match domain.helper_mutation_begin(epoch, operation_id, "new-mutation") {
            Ok(super::HelperMutationBegin::Proceed(lease)) => lease,
            Ok(super::HelperMutationBegin::Replay(_)) => {
                panic!("fresh eviction-test operation must proceed")
            }
            Err(reason) => panic!("fresh eviction-test operation must proceed: {reason}"),
        };
        lease.complete(super::HelperMutationOutcome::default());
    }

    fn seed_wrap_store(
        domain: &super::SessionDomain,
        seq: u64,
        records: &[(&str, u64)],
    ) {
        let mut store = domain
            .helper_mutations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (index, (operation_id, last_used)) in records.iter().enumerate() {
            let key = (7, (*operation_id).to_string());
            let mutation_id = format!("mutation-{operation_id}");
            let eviction_id = index as u64;
            assert!(store.used_eviction_ids.insert(eviction_id));
            store.records.insert(
                key.clone(),
                super::HelperMutationRecord {
                    mutation_id,
                    outcome: super::HelperMutationOutcome::default(),
                    last_used_era: 0,
                    last_used: *last_used,
                    eviction_id,
                },
            );
            store.eviction.insert((7, 0, *last_used, eviction_id), key);
        }
        store.seq = seq;
    }

    fn replay_helper_mutation(domain: &super::SessionDomain, operation_id: &str) {
        match domain.helper_mutation_begin(
            7,
            operation_id,
            &format!("mutation-{operation_id}"),
        ) {
            Ok(super::HelperMutationBegin::Replay(_)) => {}
            Ok(super::HelperMutationBegin::Proceed(_)) => {
                panic!("a completed mutation must replay")
            }
            Err(reason) => panic!("a completed mutation must replay: {reason}"),
        }
    }

    fn assert_eviction_index_matches_records(domain: &super::SessionDomain) {
        let store = domain.helper_mutations.lock().unwrap();
        let completed_count = store
            .records
            .keys()
            .filter(|key| !store.in_flight.contains_key(*key))
            .count();
        assert_eq!(store.eviction.len(), completed_count);
        for (key, record) in &store.records {
            if !store.in_flight.contains_key(key) {
                assert_eq!(
                    store
                        .eviction
                        .get(&(
                            key.0,
                            record.last_used_era,
                            record.last_used,
                            record.eviction_id
                        )),
                    Some(key),
                );
            }
        }
    }

    #[test]
    fn helper_mutation_eviction_wrap_safe_replay_sequence_18397() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        seed_helper_mutation_store(
            domain,
            [(7, "A", 1), (7, "B", 2), (7, "C", 3)],
            &[],
            false,
        );
        domain.helper_mutations.lock().unwrap().seq = u64::MAX;

        replay_helper_mutation(domain, "C");
        replay_helper_mutation(domain, "C");
        replay_helper_mutation(domain, "A");
        replay_helper_mutation(domain, "C");

        complete_helper_mutation(domain, 50, "incoming");
        assert_eviction_index_matches_records(domain);
        let store = domain.helper_mutations.lock().unwrap();
        assert!(!store.records.contains_key(&(7, "B".to_string())));
        assert!(store.records.contains_key(&(7, "A".to_string())));
        assert!(store.records.contains_key(&(7, "C".to_string())));
        assert_eq!(store.eviction.len(), store.records.len());
    }

    #[test]
    fn helper_mutation_eviction_wrap_safe_completion_insert_18397() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        seed_wrap_store(
            domain,
            u64::MAX,
            &[("A", 1), ("B", 2), ("C", 3)],
        );

        complete_helper_mutation(domain, 7, "new-0");
        complete_helper_mutation(domain, 7, "new-1");

        assert_eviction_index_matches_records(domain);
        let store = domain.helper_mutations.lock().unwrap();
        assert_eq!(
            store.eviction.first_key_value().unwrap().1,
            &(7, "A".to_string())
        );
    }

    #[test]
    fn helper_mutation_eviction_tied_lru_keeps_epoch_and_sequence_order_18397() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        seed_helper_mutation_store(
            domain,
            [
                (1, "tie-first", 1),
                (1, "tie-second", 1),
                (1, "true-lru", 0),
            ],
            &[],
            false,
        );

        complete_helper_mutation(domain, 50, "incoming-1");
        complete_helper_mutation(domain, 50, "incoming-2");

        let store = domain.helper_mutations.lock().unwrap();
        assert!(!store.records.contains_key(&(1, "true-lru".to_string())));
        assert!(!store.records.contains_key(&(1, "tie-first".to_string())));
        assert!(store.records.contains_key(&(1, "tie-second".to_string())));
        assert_eq!(store.eviction.len(), store.records.len());
    }

    /// FAIL-ON-REVERT: choose the minimum `(epoch, sequence_era, last_used)`
    /// tuple, with record id breaking exact ties—not HashMap order, epoch
    /// alone, or LRU alone.
    #[test]
    fn helper_mutation_eviction_prefers_oldest_epoch_then_lru_18396() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        seed_helper_mutation_store(
            domain,
            [
                (1, "old-epoch-lru", 2),
                (1, "old-epoch-newer", 3),
                (2, "new-epoch-old-seq", 1),
            ],
            &[],
            false,
        );

        complete_helper_mutation(domain, 50, "incoming");

        let store = domain.helper_mutations.lock().unwrap();
        assert!(!store.records.contains_key(&(1, "old-epoch-lru".to_string())));
        assert!(store.records.contains_key(&(1, "old-epoch-newer".to_string())));
        assert!(store.records.contains_key(&(2, "new-epoch-old-seq".to_string())));
        assert_eq!(store.records.len(), HELPER_MUTATION_CAPACITY);
        assert_eq!(store.eviction.len(), store.records.len());
    }

    /// FAIL-ON-REVERT: replay refreshes the record's LRU position in both maps,
    /// so the next completion evicts the next-oldest record instead.
    #[test]
    fn helper_mutation_eviction_replay_refreshes_lru_18396() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        seed_helper_mutation_store(
            domain,
            [
                (1, "replayed", 1),
                (1, "next-oldest", 2),
                (2, "newer-epoch", 0),
            ],
            &[],
            false,
        );

        assert!(matches!(
            domain.helper_mutation_begin(1, "replayed", "mutation-replayed"),
            Ok(super::HelperMutationBegin::Replay(_))
        ));
        complete_helper_mutation(domain, 50, "incoming");

        let store = domain.helper_mutations.lock().unwrap();
        assert!(store.records.contains_key(&(1, "replayed".to_string())));
        assert!(!store.records.contains_key(&(1, "next-oldest".to_string())));
        let replayed = store
            .records
            .get(&(1, "replayed".to_string()))
            .expect("replayed record remains");
        assert_eq!(replayed.last_used_era, 0);
        assert_eq!(replayed.last_used, 20_001);
        assert!(store.eviction.contains_key(&(
            1,
            replayed.last_used_era,
            replayed.last_used,
            replayed.eviction_id
        )));
    }

    /// In-flight records are absent from the eviction index; if all indexed
    /// candidates are in-flight, completion inserts over capacity instead.
    #[test]
    fn helper_mutation_eviction_protects_in_flight_and_overflows_when_all_flight_18396() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain();
        seed_helper_mutation_store(
            domain,
            [
                (1, "protected", 1),
                (1, "eligible", 2),
                (2, "later-epoch", 0),
            ],
            &["protected"],
            false,
        );
        complete_helper_mutation(domain, 50, "incoming");
        {
            let store = domain.helper_mutations.lock().unwrap();
            assert!(store.records.contains_key(&(1, "protected".to_string())));
            assert!(!store.records.contains_key(&(1, "eligible".to_string())));
            assert!(store.in_flight.contains_key(&(1, "protected".to_string())));
        }

        let all_flight_coordinator = Coordinator::new();
        let all_flight_domain = all_flight_coordinator.session_domain();
        seed_helper_mutation_store(
            all_flight_domain,
            [
                (1, "flight-1", 1),
                (1, "flight-2", 2),
                (2, "flight-3", 0),
            ],
            &[],
            true,
        );
        complete_helper_mutation(all_flight_domain, 50, "incoming");

        let store = all_flight_domain.helper_mutations.lock().unwrap();
        assert_eq!(store.records.len(), HELPER_MUTATION_CAPACITY + 1);
        assert_eq!(store.eviction.len(), 1);
        assert!(store.records.contains_key(&(1, "flight-1".to_string())));
        assert!(store.records.contains_key(&(1, "flight-2".to_string())));
        assert!(store.records.contains_key(&(2, "flight-3".to_string())));
    }
}

/// #9629: timing-free decision table for `try_refresh_ha_leases`.
///
/// Each cell pins one rule of the build-map-then-diff-then-maybe-store
/// contract (stored-empty refuse-all, last-wins duplicates, valid-lease mint,
/// expired matching-active resurrection on fresh heartbeat (#14943) vs
/// expired mismatch never-resurrect, zero-refreshed → NeedsLock).
/// No sleeps, no threads; the race-closer serialization cell lives in
/// `server/tests.rs` with the `ha_mutex_for_test` handle.
#[cfg(test)]
mod try_refresh_9629_tests {
    use crate::afxdp::Coordinator;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::HaRefreshOutcome;

    fn group(rg_id: i32, active: bool, watchdog_timestamp: u64) -> crate::HAGroupStatus {
        crate::HAGroupStatus {
            rg_id,
            active,
            watchdog_timestamp,
            ..Default::default()
        }
    }

    fn seed(coordinator: &Coordinator, entries: &[(i32, bool)]) {
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        let mut state = BTreeMap::new();
        for (rg_id, active) in entries {
            state.insert(
                *rg_id,
                crate::afxdp::HAGroupRuntime {
                    active: *active,
                    watchdog_timestamp: now_secs,
                    lease: if *active {
                        crate::afxdp::HAGroupRuntime::active_lease_until(now_secs, now_secs)
                    } else {
                        crate::afxdp::HAForwardingLease::Inactive
                    },
                },
            );
        }
        coordinator.ha.rg_runtime.store(Arc::new(state));
    }

    fn stored_active(coordinator: &Coordinator, rg_id: i32) -> Option<bool> {
        coordinator
            .ha
            .rg_runtime
            .load()
            .get(&rg_id)
            .map(|runtime| runtime.active)
    }

    fn stored_forwarding_active(coordinator: &Coordinator, rg_id: i32) -> bool {
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        coordinator
            .ha
            .rg_runtime
            .load()
            .get(&rg_id)
            .map(|runtime| runtime.is_forwarding_active(now_secs))
            .unwrap_or(false)
    }

    /// Empty incoming is a CLEAR owned by main, even when stored is already
    /// empty (no-op must still route to main, never be acked here).
    #[test]
    fn empty_empty_needs_lock_9629() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[]),
            HaRefreshOutcome::NeedsLock
        );
        assert!(coordinator.ha.rg_runtime.load().is_empty());
    }

    /// Stored empty + any incoming active IS an activation on the locked path
    /// (`activated_owner_rgs` None-arm); serving it here would steal epoch
    /// bumps, fan-out, prewarm, republish and neighbor warm permanently.
    #[test]
    fn empty_active_needs_lock_9629() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, true, 0)]),
            HaRefreshOutcome::NeedsLock
        );
        assert!(coordinator.ha.rg_runtime.load().is_empty());
    }

    /// Stored empty + all incoming inactive is REFUSED (verdict item 2): an
    /// earlier revision served it as side-effect-free, but a standby watchdog
    /// snapshot arriving after a cluster→standalone CLEAR would restore the
    /// obsolete inventory and strand transit HAInactive. Watchdog refreshes
    /// must never create inventory; first inventory always arrives via main.
    #[test]
    fn empty_inactive_needs_lock_9629() {
        let coordinator = Coordinator::new();
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, false, 7), group(2, false, 8)]),
            HaRefreshOutcome::NeedsLock
        );
        assert!(coordinator.ha.rg_runtime.load().is_empty());
    }

    /// Duplicate `rg_id`s resolve last-wins exactly like the locked insert
    /// loop. Stored inactive + [active, inactive]: last-wins → match → Served;
    /// first-wins would read active → mismatch stored-inactive → NeedsLock.
    #[test]
    fn duplicate_conflict_last_wins_9629() {
        let coordinator = Coordinator::new();
        seed(&coordinator, &[(1, false)]);
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, true, 10), group(1, false, 20)]),
            HaRefreshOutcome::Served(1)
        );
        assert_eq!(stored_active(&coordinator, 1), Some(false));
    }

    /// Key-set equality is order-insensitive (reversed incoming still Served).
    #[test]
    fn reorder_served_9629() {
        let coordinator = Coordinator::new();
        seed(&coordinator, &[(1, true), (2, true)]);
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(2, true, 0), group(1, true, 0)]),
            HaRefreshOutcome::Served(2)
        );
        assert!(stored_forwarding_active(&coordinator, 1));
        assert!(stored_forwarding_active(&coordinator, 2));
    }

    /// #14943: an expired stored-active with a MATCHING fresh heartbeat
    /// (incoming active, no demotion intent — Go overlays demotion intent
    /// as inactive, so matching-active can only mean "still owner") is
    /// resurrected on the fast path with a lease minted from the incoming
    /// watchdog, exactly as the locked path would mint it. Pre-fix this
    /// returned NeedsLock, which the watchdog treats as throttle-success
    /// (no control retry), stranding the runtime lease expired forever
    /// and demoting every flow-cache hit to HAInactive (#14300). The
    /// whole-set store is atomic, so a healthy sibling RG is published
    /// together with the resurrected one.
    #[test]
    fn expired_matching_active_resurrected_by_fresh_heartbeat_14943() {
        let coordinator = Coordinator::new();
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        let expired = crate::afxdp::HAGroupRuntime {
            active: true,
            watchdog_timestamp: now_secs.saturating_sub(11),
            lease: crate::afxdp::HAForwardingLease::ActiveUntil(now_secs.saturating_sub(1)),
        };
        let healthy = crate::afxdp::HAGroupRuntime {
            active: true,
            watchdog_timestamp: now_secs,
            lease: crate::afxdp::HAForwardingLease::ActiveUntil(now_secs.saturating_add(2)),
        };
        coordinator
            .ha
            .rg_runtime
            .store(Arc::new(BTreeMap::from([(1, expired), (2, healthy)])));
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, true, now_secs), group(2, true, now_secs)]),
            HaRefreshOutcome::Served(2)
        );
        let stored = coordinator.ha.rg_runtime.load();
        let resurrected = stored.get(&1).expect("expired runtime remains");
        assert!(resurrected.active);
        assert_eq!(resurrected.watchdog_timestamp, now_secs);
        assert!(
            resurrected.is_forwarding_active(now_secs),
            "fresh heartbeat must resurrect the expired stored-active lease"
        );
        assert!(matches!(
            resurrected.lease,
            crate::afxdp::HAForwardingLease::ActiveUntil(until)
                if until >= now_secs.saturating_add(10)
        ));
        assert!(stored
            .get(&2)
            .expect("healthy runtime remains")
            .is_forwarding_active(now_secs));
    }

    /// A matching active refresh still renews a valid stored lease.
    #[test]
    fn matching_active_renews_valid_lease_10787() {
        let coordinator = Coordinator::new();
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        coordinator.ha.rg_runtime.store(Arc::new(BTreeMap::from([(
            1,
            crate::afxdp::HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: crate::afxdp::HAForwardingLease::ActiveUntil(now_secs.saturating_add(2)),
            },
        )])));
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, true, 0)]),
            HaRefreshOutcome::Served(1)
        );
        let stored = coordinator.ha.rg_runtime.load();
        let renewed = stored.get(&1).expect("active runtime remains stored");
        assert!(renewed.is_forwarding_active(now_secs));
        assert!(matches!(
            renewed.lease,
            crate::afxdp::HAForwardingLease::ActiveUntil(until)
                if until > now_secs.saturating_add(2)
        ));
    }

    /// Full flip to inactive with stored active mints fresh leases for STORED
    /// ownership (demotion pending, blocked on main) instead of skipping.
    /// Ownership unchanged, liveness fresh — Go-4 over skip starvation.
    #[test]
    fn full_flip_mints_stored_active_lease_9629() {
        let coordinator = Coordinator::new();
        seed(&coordinator, &[(1, true), (2, true)]);
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, false, 0), group(2, false, 0)]),
            HaRefreshOutcome::Served(2)
        );
        assert_eq!(stored_active(&coordinator, 1), Some(true));
        assert_eq!(stored_active(&coordinator, 2), Some(true));
        assert!(stored_forwarding_active(&coordinator, 1));
        assert!(stored_forwarding_active(&coordinator, 2));
    }

    /// Join (incoming key not in stored) is a membership change owned by main.
    #[test]
    fn join_needs_lock_9629() {
        let coordinator = Coordinator::new();
        seed(&coordinator, &[(1, true)]);
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, true, 0), group(2, true, 0)]),
            HaRefreshOutcome::NeedsLock
        );
        assert_eq!(coordinator.ha.rg_runtime.load().len(), 1);
        assert_eq!(stored_active(&coordinator, 2), None);
    }

    /// Leave (stored key not in incoming) is a membership change owned by main.
    #[test]
    fn leave_needs_lock_9629() {
        let coordinator = Coordinator::new();
        seed(&coordinator, &[(1, true), (2, true)]);
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, true, 0)]),
            HaRefreshOutcome::NeedsLock
        );
        assert_eq!(coordinator.ha.rg_runtime.load().len(), 2);
    }

    /// Pure no-op (every RG mismatch stored-inactive, e.g. single-RG
    /// activation pending) is never recorded as publish. Main owns it.
    #[test]
    fn all_mismatch_inactive_needs_lock_9629() {
        let coordinator = Coordinator::new();
        seed(&coordinator, &[(1, false)]);
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, true, 0)]),
            HaRefreshOutcome::NeedsLock
        );
        assert_eq!(stored_active(&coordinator, 1), Some(false));
    }

    /// Expired stored-active + incoming-inactive is NEVER resurrected
    /// (verdict item 3): the demotion it waited on may have partially landed
    /// elsewhere, so minting on a dead lease would re-arm an owner the
    /// control plane already dropped. Fail-closed: keep + NeedsLock.
    #[test]
    fn expired_stored_active_incoming_inactive_needs_lock_9629() {
        let coordinator = Coordinator::new();
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        coordinator.ha.rg_runtime.store(Arc::new(BTreeMap::from([(
            1,
            crate::afxdp::HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs.saturating_sub(11),
                lease: crate::afxdp::HAForwardingLease::ActiveUntil(
                    now_secs.saturating_sub(1),
                ),
            },
        )])));
        assert!(!stored_forwarding_active(&coordinator, 1));
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, false, 0)]),
            HaRefreshOutcome::NeedsLock
        );
        assert!(!stored_forwarding_active(&coordinator, 1));
    }

    /// Mismatch on a VALID stored-active lease mints (Go-4): the post-call
    /// `lease_until` strictly exceeds the seeded one, proving a mint rather
    /// than a keep (a non-minting implementation would also read active on a
    /// fresh seed, so activity alone cannot prove renewal). Seeded short
    /// (`now+2`) vs minted (`now+10`): ≥8s apart, truncation-proof.
    #[test]
    fn mismatch_renews_valid_stored_active_lease_9629() {
        let coordinator = Coordinator::new();
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        coordinator.ha.rg_runtime.store(Arc::new(BTreeMap::from([(
            1,
            crate::afxdp::HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: crate::afxdp::HAForwardingLease::ActiveUntil(
                    now_secs.saturating_add(2),
                ),
            },
        )])));
        let before = coordinator
            .ha
            .rg_runtime
            .load()
            .get(&1)
            .and_then(|runtime| match runtime.lease {
                crate::afxdp::HAForwardingLease::ActiveUntil(until) => Some(until),
                crate::afxdp::HAForwardingLease::Inactive => None,
            })
            .expect("seeded short active lease");
        let domain = coordinator.session_domain().clone();
        assert_eq!(
            domain.try_refresh_ha_leases(&[group(1, false, 0)]),
            HaRefreshOutcome::Served(1)
        );
        let after = coordinator
            .ha
            .rg_runtime
            .load()
            .get(&1)
            .and_then(|runtime| match runtime.lease {
                crate::afxdp::HAForwardingLease::ActiveUntil(until) => Some(until),
                crate::afxdp::HAForwardingLease::Inactive => None,
            })
            .expect("minted active lease");
        assert!(
            after > before,
            "refreshed lease_until ({after}) must strictly exceed seeded ({before}); equality would mean keep-not-mint"
        );
        assert_eq!(stored_active(&coordinator, 1), Some(true));
    }

    /// The helper's lease predicate is inclusive: a receipt is valid through
    /// `now == lease_until`, not only while `now < lease_until`. Pin the
    /// equality boundary directly so Go's stateful mirror cannot drift to a
    /// strict comparison.
    #[test]
    fn lease_until_equality_is_forwarding_active_9629() {
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        let runtime = crate::afxdp::HAGroupRuntime {
            active: true,
            watchdog_timestamp: 0,
            lease: crate::afxdp::HAForwardingLease::ActiveUntil(now_secs),
        };
        assert!(runtime.is_forwarding_active(now_secs));
    }

    /// #16382: a MIXED set — RG0/RG2 matching inactive (refreshable) and
    /// RG1 activation-pending (stored inactive, incoming active) — must
    /// route the WHOLE set to the locked path. Pre-fix the pending RG was
    /// kept inactive but the set still stored (refreshed=2), so the next
    /// tick read stored==incoming for RG0/RG2 only — and once any later
    /// publish flipped RG1, its match arm re-minted without the locked
    /// transition; live (D31) the servicing workers' cached snapshot
    /// stayed active=false/Inactive for seconds at the failover instant
    /// while the status view already read rg1 active=true.
    /// FAIL-ON-REVERT: restoring keep-and-store makes this call Served.
    #[test]
    fn mixed_set_activation_pending_needs_lock_16382() {
        let coordinator = Coordinator::new();
        seed(&coordinator, &[(0, false), (1, false), (2, false)]);
        let domain = coordinator.session_domain().clone();
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        assert_eq!(
            domain.try_refresh_ha_leases(&[
                group(0, false, now_secs),
                group(1, true, now_secs),
                group(2, false, now_secs)
            ]),
            HaRefreshOutcome::NeedsLock,
            "an activation anywhere in the set is owned by the locked path"
        );
        assert_eq!(stored_active(&coordinator, 1), Some(false));
        assert!(!stored_forwarding_active(&coordinator, 1));
        // A repeated identical tick cannot launder the pending activation
        // into a match-arm mint either.
        assert_eq!(
            domain.try_refresh_ha_leases(&[
                group(0, false, now_secs),
                group(1, true, now_secs),
                group(2, false, now_secs)
            ]),
            HaRefreshOutcome::NeedsLock
        );
        assert_eq!(stored_active(&coordinator, 1), Some(false));
        assert!(!stored_forwarding_active(&coordinator, 1));
    }

    /// #16382 (control): a matching set with NO activation pending still
    /// serves on the fast path — steady-state watchdog refreshes must not
    /// be routed to main.
    #[test]
    fn mixed_set_no_activation_still_served_16382() {
        let coordinator = Coordinator::new();
        seed(&coordinator, &[(0, false), (1, true), (2, false)]);
        let domain = coordinator.session_domain().clone();
        let now_secs = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        assert_eq!(
            domain.try_refresh_ha_leases(&[
                group(0, false, now_secs),
                group(1, true, now_secs),
                group(2, false, now_secs)
            ]),
            HaRefreshOutcome::Served(3)
        );
        assert!(stored_forwarding_active(&coordinator, 1));
    }
}
