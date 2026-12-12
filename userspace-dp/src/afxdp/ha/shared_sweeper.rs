//! #18792 Phase 1 (Component 4): budgeted low-priority sweeper (`xpf-shared-gc`)
//! for un-materialized shared sessions in `ShardedSharedSessions`.
//!
//! Because P1/P3/P4 no longer eagerly fan out `WorkerCommand::UpsertSynced` /
//! `PrewarmKeys` to every worker, peer-synced standby rows and post-respawn
//! `unowned_local_authority` rows live solely in `ShardedSharedSessions` until
//! a packet hits. This sweeper enforces the exact `#2120` 3-way lifecycle
//! (HOLD -> `ReapStaleSynced` on standby; SELF-HEAL -> AGE with HA Close +
//! `RT_FLOW SESSION_CLOSE` on locally forwarding-active RGs) without ever
//! blocking the packet path or issuing BPF syscalls under any shard lock.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::afxdp::ha::SessionDomain;
use crate::afxdp::shared_ops::{
    SHARED_SESSION_SHARDS, SharedRemoval, find_shared_bare_tuple_survivor,
    remove_shared_session_if,
};
use crate::afxdp::worker::SyncedSessionEntry;
use crate::afxdp::*;
use crate::session::{
    STALE_SYNCED_CEILING_ABS_NS, STALE_SYNCED_CEILING_MULT, SessionKey, reverse_session_key,
    synced_entry_timeout_ns,
};

/// Maximum logical session pairs acted on (self-healed, held-stamped, aged,
/// or stale-reaped) per 1 Hz background sweep slice.
pub(crate) const SHARED_SWEEP_REAP_BUDGET: usize = 64;

/// Background sweep cadence (1 Hz). Shutdown wakes immediately via `Condvar`.
const SHARED_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Deterministic report of one `SharedSessionSweeper` pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SharedSweepReport {
    pub scanned: usize,
    pub self_healed: usize,
    pub held: usize,
    pub aged: usize,
    pub reaped_stale_synced: usize,
    pub skipped_materialized: usize,
    pub skipped_local_owned: usize,
    pub skipped_live_served: usize,
    pub skipped_gate_busy: usize,
}

struct SharedSweeperState {
    stop_lock: Mutex<bool>,
    stop_flag: AtomicBool,
    wake: Condvar,
    shard_cursor: AtomicUsize,
}

/// Low-priority supervised aux thread (`xpf-shared-gc`) running
/// [`sweep_shared_sessions_slice`] at 1 Hz. Joined cleanly in
/// `Coordinator::stop_inner` and `Drop`.
pub(in crate::afxdp) struct SharedSessionSweeper {
    shared: Arc<SharedSweeperState>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl SharedSessionSweeper {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            shared: Arc::new(SharedSweeperState {
                stop_lock: Mutex::new(false),
                stop_flag: AtomicBool::new(false),
                wake: Condvar::new(),
                shard_cursor: AtomicUsize::new(0),
            }),
            thread: Mutex::new(None),
        }
    }

    /// Start (or keep running) the `xpf-shared-gc` supervised aux thread.
    pub(in crate::afxdp) fn start(&self, domain: SessionDomain) {
        let mut thread_slot = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let needs_spawn = match thread_slot.as_ref() {
            None => true,
            Some(handle) => handle.is_finished(),
        };
        if !needs_spawn {
            return;
        }
        if let Some(old) = thread_slot.take() {
            let _ = old.join();
        }
        {
            let mut stop = self
                .shared
                .stop_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *stop = false;
            self.shared.stop_flag.store(false, Ordering::Release);
        }
        let shared = Arc::clone(&self.shared);
        match crate::afxdp::coordinator::spawn_supervised_aux("xpf-shared-gc", move || {
            shared_sweeper_loop(shared, domain);
        }) {
            Ok(handle) => {
                *thread_slot = Some(handle);
            }
            Err(err) => {
                eprintln!("xpf-userspace-dp: shared session sweeper spawn failed: {err}");
            }
        }
    }

    /// Stop and synchronously join `xpf-shared-gc`. Wakes immediately via
    /// `Condvar` so shutdown latency is sub-millisecond.
    pub(in crate::afxdp) fn stop_and_join(&self, restartable: bool) {
        {
            let mut stop = self
                .shared
                .stop_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *stop = true;
            self.shared.stop_flag.store(true, Ordering::Release);
            self.shared.wake.notify_all();
        }
        let handle = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        if restartable {
            let mut stop = self
                .shared
                .stop_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *stop = false;
            self.shared.stop_flag.store(false, Ordering::Release);
        }
    }
}

impl Drop for SharedSessionSweeper {
    fn drop(&mut self) {
        self.stop_and_join(false);
    }
}

fn shared_sweeper_loop(shared: Arc<SharedSweeperState>, domain: SessionDomain) {
    loop {
        {
            let stop = shared
                .stop_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *stop {
                break;
            }
            let (stop, _) = shared
                .wake
                .wait_timeout(stop, SHARED_SWEEP_INTERVAL)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *stop {
                break;
            }
        }
        if shared.stop_flag.load(Ordering::Acquire) {
            break;
        }
        let now_ns = monotonic_nanos();
        let _ = sweep_shared_sessions_slice(
            &domain,
            now_ns,
            &shared.shard_cursor,
            SHARED_SWEEP_REAP_BUDGET,
            Some(&shared.stop_flag),
        );
    }
}

#[inline]
fn effective_expires_after_ns(entry: &SyncedSessionEntry) -> u64 {
    if entry.expires_after_ns != 0 {
        entry.expires_after_ns
    } else {
        synced_entry_timeout_ns(
            entry.protocol,
            entry.tcp_flags,
            entry.metadata.inactivity_timeout_ns,
            entry.tcp_close_class,
            entry.tcp_handshake_state,
            entry.rev_packets,
        )
    }
}

#[inline]
fn effective_last_activity_ns(
    entry: &SyncedSessionEntry,
    live_served_ns: u64,
) -> u64 {
    entry
        .last_activity_ns
        .max(entry.last_served_ns)
        .max(entry.sibling_last_seen_ns)
        .max(live_served_ns)
}

/// Deterministic full-table sweep entry point for tests (drives exact `now_ns`
/// across all 64 shards without sleeps).
pub(crate) fn sweep_shared_sessions_once_at(
    domain: &SessionDomain,
    now_ns: u64,
) -> SharedSweepReport {
    let cursor = AtomicUsize::new(0);
    sweep_shared_sessions_slice(domain, now_ns, &cursor, usize::MAX, None)
}

/// Walk `ShardedSharedSessions` shard-by-shard starting from `cursor`, taking
/// at most `reap_budget` actions across up to 64 shards in this slice.
///
/// Strict lock discipline (#19145/#19147/#18658):
/// - Locks at most ONE shard at a time and releases it before acquiring
///   `TupleGate`, performing NAT release, or issuing any BPF syscall.
/// - Never issues any BPF syscall while holding any shared-map shard lock.
pub(crate) fn sweep_shared_sessions_slice(
    domain: &SessionDomain,
    now_ns: u64,
    cursor: &AtomicUsize,
    reap_budget: usize,
    stop_flag: Option<&AtomicBool>,
) -> SharedSweepReport {
    let mut report = SharedSweepReport::default();
    if domain.sessions.synced.is_empty() || reap_budget == 0 {
        return report;
    }
    let start_shard = cursor.load(Ordering::Relaxed) % SHARED_SESSION_SHARDS;
    let mut actions = 0usize;
    let mut shards_visited = 0usize;

    for offset in 0..SHARED_SESSION_SHARDS {
        if actions >= reap_budget || stop_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            break;
        }
        let shard_idx = (start_shard + offset) % SHARED_SESSION_SHARDS;
        shards_visited += 1;

        // Phase 1: scan ONE shard under its shard lock; collect only idle-crossed
        // un-materialized candidate keys, then release the shard lock immediately.
        let mut candidates: Vec<(SessionKey, SessionKey, u64)> = Vec::new();
        {
            let shard = domain.sessions.synced.lock_shard(shard_idx);
            for entry in shard.values() {
                if entry.metadata.is_reverse {
                    continue;
                }
                report.scanned += 1;
                if entry.materialized_workers != 0 {
                    report.skipped_materialized += 1;
                    continue;
                }
                if !entry.origin.is_peer_synced()
                    && !domain
                        .sessions
                        .owner_rg_indexes
                        .unowned_local_authority
                        .contains_under_shared_lock(&entry.key)
                {
                    report.skipped_local_owned += 1;
                    continue;
                }
                let timeout_ns = effective_expires_after_ns(entry);
                let last_act = effective_last_activity_ns(entry, 0);
                if now_ns.saturating_sub(last_act) <= timeout_ns {
                    continue;
                }
                let rev_key = reverse_session_key(&entry.key, entry.decision.nat);
                candidates.push((entry.key.clone(), rev_key, entry.session_id));
            }
        }

        if candidates.is_empty() {
            continue;
        }

        // Phase 2: evaluate each candidate outside the shard lock under
        // TupleGate lease, re-verifying all invariants before acting.
        let view = domain.runtime_view();
        let forwarding = view.forwarding();
        let now_secs = now_ns / 1_000_000_000;

        for (fwd_key, rev_key, snap_session_id) in candidates {
            if actions >= reap_budget || stop_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                break;
            }
            // Fast pre-gate check against live-served clocks so active traffic
            // served by any worker never contends on TupleGate.
            let pre_live_served = read_pair_live_served(domain, &fwd_key, &rev_key, snap_session_id);
            if pre_live_served != 0 {
                if let Some(cur_timeout) = domain.sessions.synced.with_entry(&fwd_key, |opt| {
                    opt.and_then(|e| {
                        (e.session_id == snap_session_id).then(|| effective_expires_after_ns(e))
                    })
                }) {
                    if now_ns.saturating_sub(pre_live_served) <= cur_timeout {
                        report.skipped_live_served += 1;
                        continue;
                    }
                }
            }

            let lease_keys: Vec<SessionKey> = if rev_key != fwd_key {
                vec![fwd_key.clone(), rev_key.clone()]
            } else {
                vec![fwd_key.clone()]
            };
            let lease = match crate::afxdp::bpf_map::global_tuple_gate().acquire_lease(lease_keys) {
                Ok(lease) => lease,
                Err(_) => {
                    report.skipped_gate_busy += 1;
                    continue;
                }
            };
            if lease.begin_finalizing().is_err() {
                report.skipped_gate_busy += 1;
                continue;
            }

            // Authoritative re-read under TupleGate lease.
            let Some(entry) = domain.sessions.synced.get_cloned(&fwd_key) else {
                continue;
            };
            if entry.metadata.is_reverse || entry.session_id != snap_session_id {
                continue;
            }
            if entry.materialized_workers != 0 {
                report.skipped_materialized += 1;
                continue;
            }
            if !entry.origin.is_peer_synced()
                && !domain
                    .sessions
                    .owner_rg_indexes
                    .unowned_local_authority
                    .contains_fast(&fwd_key)
            {
                report.skipped_local_owned += 1;
                continue;
            }
            // If NAT changed concurrently, rev_key might not be covered by lease.
            let current_rev_key = reverse_session_key(&entry.key, entry.decision.nat);
            if !lease.covers(&current_rev_key) {
                report.skipped_gate_busy += 1;
                continue;
            }
            // #18792 (reverse-companion protection): if a worker materialized
            // or locally owns the reverse companion (e.g. reply-first hit on
            // split-RG or zero-id skip), skip the entire pair so we never rip
            // the forward row out from under a live reverse worker!
            if current_rev_key != fwd_key
                && let Some(rev_entry) = domain.sessions.synced.get_cloned(&current_rev_key)
                && rev_entry.metadata.is_reverse
                && rev_entry.session_id == entry.session_id
            {
                if rev_entry.materialized_workers != 0 {
                    report.skipped_materialized += 1;
                    continue;
                }
                if !rev_entry.origin.is_peer_synced()
                    && !domain
                        .sessions
                        .owner_rg_indexes
                        .unowned_local_authority
                        .contains_fast(&current_rev_key)
                {
                    report.skipped_local_owned += 1;
                    continue;
                }
            }

            let timeout_ns = effective_expires_after_ns(&entry);
            let live_served_ns =
                read_pair_live_served(domain, &fwd_key, &current_rev_key, entry.session_id);
            let last_act = effective_last_activity_ns(&entry, live_served_ns);
            if now_ns.saturating_sub(last_act) <= timeout_ns {
                if live_served_ns > entry.last_activity_ns.max(entry.last_served_ns) {
                    report.skipped_live_served += 1;
                }
                continue;
            }

            // #2120 / #19065 3-way classification matching
            // `SessionTable::standby_gate_decision` verbatim:
            let peer_synced = entry.origin.is_peer_synced();
            let is_shared_promote = entry.origin == SessionOrigin::SharedPromote;
            if entry.metadata.fabric_ingress && peer_synced {
                // Peer-synced fabric-ingress rows skip HOLD and age silently
                // (no HA Close, no RT_FLOW Close; matches `session/expire.rs`).
                if remove_and_teardown_shared_pair(
                    domain,
                    forwarding,
                    &fwd_key,
                    &current_rev_key,
                    snap_session_id,
                )
                .is_some()
                {
                    report.reaped_stale_synced += 1;
                    actions += 1;
                }
                continue;
            }

            let ha_state = domain.rg_runtime.load();
            let locally_forwarding = crate::afxdp::session_glue::node_forwards_session_rg(
                ha_state.as_ref(),
                entry.metadata.owner_rg_id,
                now_secs,
            );
            let node_active = ha_state
                .values()
                .any(|group| group.is_forwarding_active(now_secs));

            if locally_forwarding {
                let current_rg_epoch = domain.rg_epochs
                    [crate::afxdp::flow_cache::rg_epoch_index(entry.metadata.owner_rg_id)]
                .load(Ordering::Acquire);
                // Only peer-synced (or a `SharedPromote` row that was actually
                // held off-RG, #19065) self-heals on an epoch edge; unheld
                // local / respawned `unowned_local_authority` rows age in one
                // timeout window without doubling their lifetime.
                if (peer_synced || (is_shared_promote && entry.first_held_ns != 0))
                    && current_rg_epoch != entry.seen_rg_epoch
                {
                    // Case 2a: SELF-HEAL on RG activation epoch edge — refresh
                    // `seen_rg_epoch` and `last_activity_ns = now_ns`, preserving
                    // `first_held_ns` for future demotion accountability.
                    let healed = domain.sessions.synced.with_entry_mut(&fwd_key, |opt| {
                        if let Some(cur) = opt
                            && cur.session_id == snap_session_id
                            && cur.materialized_workers == 0
                        {
                            cur.seen_rg_epoch = current_rg_epoch;
                            cur.last_activity_ns = cur.last_activity_ns.max(now_ns);
                            true
                        } else {
                            false
                        }
                    });
                    if healed {
                        report.self_healed += 1;
                        actions += 1;
                    }
                    continue;
                }

                // Case 2b: AGE — active-RG un-materialized idle session expires
                // with full HA Close + RT_FLOW SESSION_CLOSE + NAT/BPF teardown.
                if let Some(removed_fwd) = remove_and_teardown_shared_pair(
                    domain,
                    forwarding,
                    &fwd_key,
                    &current_rev_key,
                    snap_session_id,
                ) {
                    domain.emit_shared_sweeper_close(forwarding, &removed_fwd);
                    report.aged += 1;
                    actions += 1;
                }
            } else if peer_synced || is_shared_promote || node_active {
                // Case 3: Off-RG (Standby / Demoted) — HOLD until
                // STALE_SYNCED_CEILING (`min(3 * timeout, 7d)`), then
                // `ReapStaleSynced` silently (no HA Close, no RT_FLOW Close).
                if entry.first_held_ns == 0 {
                    let stamped = domain.sessions.synced.with_entry_mut(&fwd_key, |opt| {
                        if let Some(cur) = opt
                            && cur.session_id == snap_session_id
                            && cur.materialized_workers == 0
                            && cur.first_held_ns == 0
                        {
                            cur.first_held_ns = now_ns;
                            true
                        } else {
                            false
                        }
                    });
                    if stamped {
                        report.held += 1;
                        actions += 1;
                    }
                    continue;
                }
                let ceiling = timeout_ns
                    .saturating_mul(STALE_SYNCED_CEILING_MULT)
                    .min(STALE_SYNCED_CEILING_ABS_NS);
                if now_ns.saturating_sub(entry.first_held_ns) <= ceiling {
                    report.held += 1;
                    continue;
                }
                if remove_and_teardown_shared_pair(
                    domain,
                    forwarding,
                    &fwd_key,
                    &current_rev_key,
                    snap_session_id,
                )
                .is_some()
                {
                    report.reaped_stale_synced += 1;
                    actions += 1;
                }
            } else {
                // Standalone node (`!node_active`) aging an unowned local row:
                // age cleanly with Close emission.
                if let Some(removed_fwd) = remove_and_teardown_shared_pair(
                    domain,
                    forwarding,
                    &fwd_key,
                    &current_rev_key,
                    snap_session_id,
                ) {
                    domain.emit_shared_sweeper_close(forwarding, &removed_fwd);
                    report.aged += 1;
                    actions += 1;
                }
            }
        }
    }

    cursor.store(
        (start_shard + shards_visited) % SHARED_SESSION_SHARDS,
        Ordering::Relaxed,
    );
    report
}

#[inline]
fn read_pair_live_served(
    domain: &SessionDomain,
    fwd_key: &SessionKey,
    rev_key: &SessionKey,
    session_id: u64,
) -> u64 {
    let clocks = &domain.sessions.owner_rg_indexes.live_served_clocks;
    let fwd_ts = clocks.read_for_incarnation(fwd_key, session_id);
    if rev_key != fwd_key {
        fwd_ts.max(clocks.read_for_incarnation(rev_key, session_id))
    } else {
        fwd_ts
    }
}

/// Remove forward + companion reverse from `ShardedSharedSessions`, tear down
/// BPF steering & conntrack (outside all shard locks, respecting `#19217`),
/// and release `NatHolder::SharedAuthority` + `CoordinatorImported` hold.
fn remove_and_teardown_shared_pair(
    domain: &SessionDomain,
    forwarding: &ForwardingState,
    fwd_key: &SessionKey,
    rev_key: &SessionKey,
    expected_session_id: u64,
) -> Option<SyncedSessionEntry> {
    // Re-verify reverse companion is still un-materialized BEFORE removing the
    // forward row (under TupleGate lease, no concurrent materialization can race).
    if rev_key != fwd_key {
        let rev_materialized = domain.sessions.synced.with_entry(rev_key, |opt| {
            opt.is_some_and(|cur| {
                cur.metadata.is_reverse
                    && cur.session_id == expected_session_id
                    && cur.materialized_workers != 0
            })
        });
        if rev_materialized {
            return None;
        }
    }
    let removed_fwd = match remove_shared_session_if(
        &domain.sessions.synced,
        &domain.sessions.nat,
        &domain.sessions.forward_wire,
        &domain.sessions.owner_rg_indexes,
        fwd_key,
        |cur| {
            !cur.metadata.is_reverse
                && cur.session_id == expected_session_id
                && cur.materialized_workers == 0
        },
    ) {
        SharedRemoval::Removed(entry) => *entry,
        SharedRemoval::Absent | SharedRemoval::Declined => return None,
    };

    let removed_rev = if rev_key != fwd_key {
        match remove_shared_session_if(
            &domain.sessions.synced,
            &domain.sessions.nat,
            &domain.sessions.forward_wire,
            &domain.sessions.owner_rg_indexes,
            rev_key,
            |cur| {
                cur.metadata.is_reverse
                    && cur.session_id == removed_fwd.session_id
                    && cur.materialized_workers == 0
            },
        ) {
            SharedRemoval::Removed(entry) => Some(*entry),
            SharedRemoval::Absent | SharedRemoval::Declined => None,
        }
    } else {
        None
    };

    // BPF steering & conntrack teardown runs strictly outside every shard lock.
    let maps = domain.bpf_maps.load();
    let v4_fd = maps.conntrack_v4_fd.as_ref().map_or(-1, |fd| fd.fd);
    let v6_fd = maps.conntrack_v6_fd.as_ref().map_or(-1, |fd| fd.fd);
    let repair_or_delete = |target: &SessionKey| {
        if let Some(survivor) = find_shared_bare_tuple_survivor(
            &domain.sessions.synced,
            &domain.sessions.owner_rg_indexes,
            target,
            Some(&removed_fwd.key),
        ) {
            let _ = domain.publish_mirror_only(&survivor);
        } else {
            let _ = crate::afxdp::bpf_map::delete_bpf_conntrack_entry_under_gate(
                v4_fd, v6_fd, target,
            );
        }
    };
    repair_or_delete(&removed_fwd.key);
    if rev_key != fwd_key {
        repair_or_delete(rev_key);
    }
    if let Some(session_map_fd) = maps.session_map_fd.as_ref() {
        let steering_map = SteeringMap {
            fd: session_map_fd.fd,
            owners: &domain.steering_owners,
            holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
        };
        delete_session_map_entry_for_removed_session(
            steering_map,
            &removed_fwd.key,
            removed_fwd.decision,
            &removed_fwd.metadata,
        );
        if rev_key != fwd_key {
            let rev_decision = removed_rev
                .as_ref()
                .map(|r| r.decision)
                .unwrap_or(removed_fwd.decision);
            let rev_metadata = removed_rev
                .as_ref()
                .map(|r| r.metadata.clone())
                .unwrap_or_else(|| {
                    let mut m = removed_fwd.metadata.clone();
                    m.is_reverse = true;
                    m
                });
            delete_session_map_entry_for_removed_session(
                steering_map,
                rev_key,
                rev_decision,
                &rev_metadata,
            );
        }
    }

    // Release NatHolder::SharedAuthority (+ CoordinatorImported persistent hold).
    let _ = domain.release_shared_authority_reservation(forwarding, &removed_fwd, &removed_fwd.key);

    Some(removed_fwd)
}
