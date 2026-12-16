//! #19314: live carry-successor propagation across pool-edit generations.
//!
//! During a live same-plan refresh (`refresh_runtime_snapshot_with_policy_state`),
//! a changed source-NAT or NAT64 pool constructs a fresh `PortAllocator` (or
//! merges a renamed pool into a surviving one) and seeds it via
//! `reseed_retained_from` / `reseed_retained_deterministic_v6_from` while
//! workers continue mutating the previous `PortAllocator` until each worker
//! asynchronously adopts the rotated `Arc<ForwardingState>`.
//!
//! To close BOTH halves of the snapshot-to-adoption race window:
//!   - **Window releases / rollbacks / worker retirements / lease clears** on
//!     `prev` mirror into every surviving `CarryTarget` so clearing a worker's
//!     holder bit or revoking a lease on `prev` also updates `next` (preventing
//!     permanent phantom reservations and unrevoked leases).
//!   - **Window mints / re-entries / lease joins / synced reserves / displaced
//!     restores** on `prev` mirror into every surviving `CarryTarget` without
//!     ever displacing a newer incumbent (`replace_incumbent = false`) and while
//!     preserving the source lease's `imported` flag (`#8121` export parity).
//!     Probing and lease-reactivation paths use `CarryPropagation::Strict` so
//!     mixed-generation workers never double-allocate the same port or reverse
//!     identity, and distinguish terminal cap/pin failures from retryable
//!     per-port contention to avoid quadratic scans under `prev.live`.
//!
//! ## Lock Ordering & Lifecycle Invariants
//! - Global total order:
//!   `CARRY_GRAPH_REGISTRATION_LOCK` (cold config-apply only)
//!     -> carry DAG order (`prev.live` -> `next.live`)
//!     -> `self.flows.shard` (dropped BEFORE locking any successor)
//!     -> `self.occupancy[i].recycle` (leaf)
//! - Acyclicity is enforced at edge registration time (`is_reachable`), so no
//!   ABBA cycle can ever form across chained edits (`gen1 -> gen2 -> gen3`),
//!   pool renames, or concurrent calls.
//! - Targets are stored as `Weak<PortAllocatorShared>` so no `Arc` reference
//!   cycle can ever leak old or new allocators; dead targets are pruned lazily.
//! - Steady-state cost after adoption (when `carry_targets.is_empty()` and
//!   `has_carry_targets == false`): ZERO extra locks, ZERO heap allocations,
//!   and one branch on a hot field already inside `PortAllocatorLiveState`.

use super::{
    DeterministicV6, LiveAllocation, NatHolder, PersistentNatPermit, PersistentSourceKey,
    PortAllocator, PortAllocatorLiveState, PortAllocatorShared, ReserveQuarantinePolicy,
    RetirePortQuarantine, RevalidationReserveResult, ReverseIdentityBaseKey,
    ReverseIdentityHostKey, TranslatedTuple, DETERMINISTIC_NAT64_BIB_TIMEOUT_NS,
    MAX_NAT_HOLDER_WORKERS,
};
use crate::nat::idle_lease_sync_8121::DeterministicPortedIdentity;
use crate::nat::source::SourceNatFlowKey;
use rustc_hash::{FxHashMap, FxHashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

/// Cold-path lock serializing carry-graph edge registration in
/// `reseed_retained_from` / `reseed_retained_deterministic_v6_from`.
/// Never acquired on any packet, allocate, release, rollback, GC, or status
/// path.
static CARRY_GRAPH_REGISTRATION_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn lock_carry_graph_registration() -> MutexGuard<'static, ()> {
    CARRY_GRAPH_REGISTRATION_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Debug)]
pub(super) enum CarryMode {
    Generic,
    DeterministicV6 {
        new_pool_v4: Arc<[Ipv4Addr]>,
        new_params: DeterministicV6,
    },
}

#[derive(Clone, Debug)]
pub(super) struct CarryTarget {
    pub(super) target: Weak<PortAllocatorShared>,
    pub(super) target_port_low: u16,
    pub(super) target_port_high: u16,
    pub(super) index_map: Arc<FxHashMap<usize, usize>>,
    pub(super) mode: CarryMode,
}

impl CarryTarget {
    pub(super) fn upgrade(&self) -> Option<PortAllocator> {
        self.target.upgrade().map(|shared| PortAllocator {
            shared,
            port_low: self.target_port_low,
            port_high: self.target_port_high,
        })
    }
}

/// Persistent-lease metadata carried alongside a flow reservation so `next`
/// preserves the exact timeout, mode, and `imported` origin flag (`#8121`).
#[derive(Clone, Copy, Debug)]
pub(super) struct CarryPersistentInfo {
    pub(super) key: PersistentSourceKey,
    pub(super) timeout_ns: u64,
    pub(super) deterministic: bool,
    pub(super) imported: bool,
}

/// How a reservation on `self` propagates into `self.live.carry_targets`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CarryPropagation {
    /// Propagate best-effort without displacing a newer incumbent on `next`
    /// (`replace_incumbent = false`). Used by synced reserves, revalidation,
    /// initial reseed replay, re-entries, and displaced restores.
    BestEffort,
    /// Propagate strictly (`replace_incumbent = false`): if any applicable
    /// downstream target rejects the candidate, roll back earlier targets and
    /// return `CarryContention` so the caller skips contended ports or fails
    /// closed on terminal caps instead of minting a duplicate tuple.
    Strict,
}

/// Why a strict carry propagation was refused by a downstream target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CarryContention {
    /// This specific port or reverse identity is contended on `next` (owned by
    /// another flow or quarantined); probing another port or address can still
    /// succeed.
    Retryable,
    /// Non-port-specific refusal on `next` (`max_tracked_flows`, persistent
    /// lease table cap, per-source lease cap, or an existing persistent lease
    /// pinned to a different tuple). Retrying other ports on this address
    /// cannot succeed and must break immediately.
    Terminal,
}

/// Returns `true` if `needle_id` is reachable from `from` along outgoing
/// `carry_targets` edges. Must be called under `CARRY_GRAPH_REGISTRATION_LOCK`.
pub(super) fn is_reachable(from: &PortAllocator, needle_id: u64) -> bool {
    let mut stack = vec![from.clone()];
    let mut visited = FxHashSet::default();
    while let Some(curr) = stack.pop() {
        let id = curr.shared.allocator_id;
        if id == needle_id {
            return true;
        }
        if !visited.insert(id) {
            continue;
        }
        let nexts: Vec<PortAllocator> = {
            let live = curr.read_live();
            live.carry_targets
                .iter()
                .filter_map(CarryTarget::upgrade)
                .collect()
        };
        stack.extend(nexts);
    }
    false
}

/// Register `target` as a live carry successor of `prev` while holding
/// `prev_live` (and `CARRY_GRAPH_REGISTRATION_LOCK`).
pub(super) fn register_carry_target_locked(
    prev: &PortAllocator,
    prev_live: &mut PortAllocatorLiveState,
    target: &PortAllocator,
    index_map: &FxHashMap<usize, usize>,
    mode: CarryMode,
) {
    let target_id = target.shared.allocator_id;
    prev_live.carry_targets.retain(|entry| {
        entry
            .target
            .upgrade()
            .is_some_and(|shared| shared.allocator_id != target_id)
    });
    prev_live.carry_targets.push(CarryTarget {
        target: Arc::downgrade(&target.shared),
        target_port_low: target.port_low,
        target_port_high: target.port_high,
        index_map: Arc::new(index_map.clone()),
        mode,
    });
    prev.shared
        .has_carry_targets
        .store(true, Ordering::Release);
}

/// Collect live carry targets and lazily prune dead `Weak` entries.
fn live_carry_targets(
    alloc: &PortAllocator,
    live: &mut PortAllocatorLiveState,
) -> Vec<(PortAllocator, Arc<FxHashMap<usize, usize>>, CarryMode)> {
    if live.carry_targets.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(live.carry_targets.len());
    live.carry_targets.retain(|entry| {
        if let Some(target) = entry.upgrade() {
            out.push((target, Arc::clone(&entry.index_map), entry.mode.clone()));
            true
        } else {
            false
        }
    });
    if live.carry_targets.is_empty() {
        alloc
            .shared
            .has_carry_targets
            .store(false, Ordering::Release);
    }
    out
}

/// Resolve persistent lease metadata (timeout, deterministic flag, and
/// `imported` origin) from `live` when `alloc` carries a persistent key.
pub(super) fn resolve_carry_persistent_info(
    live: &PortAllocatorLiveState,
    alloc: LiveAllocation,
) -> Option<CarryPersistentInfo> {
    let key = alloc.persistent_key?;
    if let Some(lease) = live.persistent_by_source.get(&key) {
        return Some(CarryPersistentInfo {
            key,
            timeout_ns: alloc.promotion_timeout_ns.unwrap_or(lease.timeout_ns),
            deterministic: lease.deterministic,
            imported: lease.imported && alloc.promotion_timeout_ns.is_none(),
        });
    }
    if alloc.deterministic {
        return Some(CarryPersistentInfo {
            key,
            timeout_ns: DETERMINISTIC_NAT64_BIB_TIMEOUT_NS,
            deterministic: true,
            imported: false,
        });
    }
    None
}

/// Outcome of applying one carry reservation to a single target.
enum SingleTargetApply {
    /// Target does not cover this address/port/mode (e.g. removed address,
    /// narrowed port range, or deterministic geometry mismatch).
    NotApplicable,
    /// Target accepted the reservation; `needs_rollback` indicates whether
    /// this call mutated `target` (for strict multi-target rollback).
    Applied { needs_rollback: bool },
    /// Target refused due to a foreign owner, conflict, or terminal cap.
    Contended(CarryContention),
}

fn apply_single_target_reserve(
    target: &PortAllocator,
    index_map: &FxHashMap<usize, usize>,
    mode: &CarryMode,
    flow: SourceNatFlowKey,
    alloc: LiveAllocation,
    holder: NatHolder,
    persistent_info: Option<CarryPersistentInfo>,
    now_ns: u64,
    propagation: CarryPropagation,
    quarantine_policy: ReserveQuarantinePolicy,
) -> SingleTargetApply {
    let Some(&new_index) = index_map.get(&alloc.addr_index) else {
        return SingleTargetApply::NotApplicable;
    };
    // #19314 / #18713: carry propagation NEVER displaces a newer incumbent on
    // `next` (`replace_incumbent = false`), preserves the source lease's exact
    // `imported` origin flag instead of tying it to `replace_incumbent`, and
    // threads `quarantine_policy` explicitly so `#19313` revalidation keeps
    // `Enforce` on carry targets while synced/live-re-entry paths pass
    // `ExemptSynced`.
    let imported_lease = persistent_info.is_some_and(|p| p.imported);
    let mut is_terminal = false;
    match mode {
        CarryMode::Generic => {
            if alloc.address_only {
                let persistent = persistent_info
                    .and_then(|p| (!p.deterministic).then_some((p.key, p.timeout_ns)));
                let mut previous_snapshot = None;
                let res = target.reserve_address_only_maybe_persistent_with_carry(
                    flow,
                    alloc.translated.ip,
                    new_index,
                    now_ns,
                    holder,
                    persistent,
                    false,
                    false,
                    imported_lease,
                    &mut previous_snapshot,
                    propagation,
                    Some(&mut is_terminal),
                );
                return match res {
                    Ok((_, outcome)) => SingleTargetApply::Applied {
                        needs_rollback: outcome.needs_rollback(),
                    },
                    Err(_) => SingleTargetApply::Contended(if is_terminal {
                        CarryContention::Terminal
                    } else {
                        CarryContention::Retryable
                    }),
                };
            }
            if !target.port_in_range(new_index, alloc.translated.port) {
                return SingleTargetApply::NotApplicable;
            }
            let persistent = persistent_info.and_then(|p| {
                (!p.deterministic && !alloc.deterministic).then_some((p.key, p.timeout_ns))
            });
            let mut previous_snapshot = None;
            let outcome = target.reserve_flow_maybe_persistent_with_carry(
                flow,
                alloc.translated,
                new_index,
                alloc.deterministic,
                None,
                now_ns,
                holder,
                persistent,
                false,
                false,
                imported_lease,
                quarantine_policy,
                &mut previous_snapshot,
                propagation,
                Some(&mut is_terminal),
            );
            match outcome {
                RevalidationReserveResult::Conflict => {
                    SingleTargetApply::Contended(if is_terminal {
                        CarryContention::Terminal
                    } else {
                        CarryContention::Retryable
                    })
                }
                other => SingleTargetApply::Applied {
                    needs_rollback: other.needs_rollback(),
                },
            }
        }
        CarryMode::DeterministicV6 {
            new_pool_v4,
            new_params,
        } => {
            if alloc.address_only || !alloc.deterministic {
                return SingleTargetApply::NotApplicable;
            }
            let Some(bib_key) = alloc.persistent_key else {
                return SingleTargetApply::NotApplicable;
            };
            let IpAddr::V6(src_v6) = flow.src_ip else {
                return SingleTargetApply::NotApplicable;
            };
            let IpAddr::V4(translated_v4) = alloc.translated.ip else {
                return SingleTargetApply::NotApplicable;
            };
            if !target.deterministic_v6_tuple_matches(
                *new_params,
                src_v6,
                new_pool_v4,
                new_index,
                translated_v4,
                alloc.translated.port,
            ) {
                return SingleTargetApply::NotApplicable;
            }
            let timeout_ns = persistent_info
                .map(|p| p.timeout_ns)
                .unwrap_or(DETERMINISTIC_NAT64_BIB_TIMEOUT_NS);
            let mut previous_snapshot = None;
            let outcome = target.reserve_flow_maybe_persistent_with_carry(
                flow,
                alloc.translated,
                new_index,
                true,
                Some(DeterministicPortedIdentity::V6(*new_params)),
                now_ns,
                holder,
                Some((bib_key, timeout_ns)),
                false,
                false,
                imported_lease,
                quarantine_policy,
                &mut previous_snapshot,
                propagation,
                Some(&mut is_terminal),
            );
            match outcome {
                RevalidationReserveResult::Conflict => {
                    SingleTargetApply::Contended(if is_terminal {
                        CarryContention::Terminal
                    } else {
                        CarryContention::Retryable
                    })
                }
                other => SingleTargetApply::Applied {
                    needs_rollback: other.needs_rollback(),
                },
            }
        }
    }
}

impl PortAllocatorLiveState {
    /// #20066: restore a carried persistent-NAT lease's complete permission
    /// buckets while keeping `persistent_address_only_owners` in lockstep.
    pub(super) fn restore_persistent_permissions(
        &mut self,
        key: PersistentSourceKey,
        permissions: super::PersistentPermissions,
    ) {
        let Some(lease) = self.persistent_by_source.get(&key).copied() else {
            return;
        };
        self.remove_persistent_address_only_owner(key, lease);
        self.persistent_permissions.insert(key, permissions);
        self.add_persistent_address_only_owner(key, lease);
    }
}

impl PortAllocator {
    /// #20066: record a persistent-NAT permission grant on `self` and propagate
    /// it to every live carry target holding `key` (strict DAG `prev -> target`
    /// order; called with `self.live` held and NO flow shard lock held).
    #[expect(
        clippy::too_many_arguments,
        reason = "#20066: permission grant carries explicit zone/scope/epoch fields"
    )]
    pub(super) fn record_and_propagate_persistent_permission_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        key: PersistentSourceKey,
        permit: PersistentNatPermit,
        flow: SourceNatFlowKey,
        egress_scope: u32,
        mint_from_zone: Option<&str>,
        permit_epoch: u64,
    ) {
        live.record_persistent_permission_with_zones(
            key,
            permit,
            flow,
            egress_scope,
            mint_from_zone,
            permit_epoch,
        );
        self.propagate_persistent_permission_to_carry_targets_locked(
            live,
            key,
            permit,
            flow,
            egress_scope,
            mint_from_zone,
            permit_epoch,
        );
    }

    /// #20066: propagate an already-recorded persistent-NAT permission grant
    /// from `self` to every live carry target holding `key` (used after
    /// `commit_pat` drops `__shard` while `self.live` is still held).
    #[expect(
        clippy::too_many_arguments,
        reason = "#20066: permission grant carries explicit zone/scope/epoch fields"
    )]
    pub(super) fn propagate_persistent_permission_to_carry_targets_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        key: PersistentSourceKey,
        permit: PersistentNatPermit,
        flow: SourceNatFlowKey,
        egress_scope: u32,
        mint_from_zone: Option<&str>,
        permit_epoch: u64,
    ) {
        if live.carry_targets.is_empty() {
            return;
        }
        let targets = live_carry_targets(self, live);
        for (target, _, _) in targets {
            let mut target_live = target.lock_live();
            if target_live.persistent_by_source.contains_key(&key) {
                target.record_and_propagate_persistent_permission_locked(
                    &mut target_live,
                    key,
                    permit,
                    flow,
                    egress_scope,
                    mint_from_zone,
                    permit_epoch,
                );
            }
        }
    }

    /// Strict carry propagation for probing window mints and lease
    /// reactivations. Must be called with `self.live` write guard held and NO
    /// flow shard guard held.
    ///
    /// If any applicable downstream target rejects the candidate, rolls back
    /// any earlier targets updated in this call (unstamped, zero quarantine)
    /// and returns `Err(CarryContention)` distinguishing retryable per-port
    /// contention from terminal cap/pin failures.
    pub(super) fn try_propagate_carry_mint_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        flow: SourceNatFlowKey,
        alloc: LiveAllocation,
        holder: NatHolder,
        persistent_info: Option<CarryPersistentInfo>,
        now_ns: u64,
    ) -> Result<(), CarryContention> {
        let targets = live_carry_targets(self, live);
        if targets.is_empty() {
            return Ok(());
        }
        let mut applied_for_rollback: Vec<PortAllocator> = Vec::new();
        for (target, index_map, mode) in targets {
            match apply_single_target_reserve(
                &target,
                &index_map,
                &mode,
                flow,
                alloc,
                holder,
                persistent_info,
                now_ns,
                CarryPropagation::Strict,
                ReserveQuarantinePolicy::Enforce,
            ) {
                SingleTargetApply::NotApplicable => {}
                SingleTargetApply::Applied { needs_rollback } => {
                    if needs_rollback {
                        applied_for_rollback.push(target);
                    }
                }
                SingleTargetApply::Contended(kind) => {
                    for rollback_target in applied_for_rollback {
                        rollback_target.rollback_flow_matching_mode(
                            flow,
                            alloc.translated,
                            Some(alloc.address_only),
                            now_ns,
                            holder,
                        );
                    }
                    return Err(kind);
                }
            }
        }
        Ok(())
    }

    /// Best-effort carry propagation for explicit reserves, re-entries, and
    /// non-displacing carry mirrors. Must be called with `self.live` write
    /// guard held and NO flow shard guard held.
    pub(super) fn propagate_carry_reserve_best_effort_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        flow: SourceNatFlowKey,
        alloc: LiveAllocation,
        holder: NatHolder,
        now_ns: u64,
        quarantine_policy: ReserveQuarantinePolicy,
    ) {
        let persistent_info = resolve_carry_persistent_info(live, alloc);
        let targets = live_carry_targets(self, live);
        for (target, index_map, mode) in targets {
            let _ = apply_single_target_reserve(
                &target,
                &index_map,
                &mode,
                flow,
                alloc,
                holder,
                persistent_info,
                now_ns,
                CarryPropagation::BestEffort,
                quarantine_policy,
            );
        }
    }

    /// Best-effort carry propagation for a full `(holders, shared_held)` holder
    /// set (e.g. `restore_displaced`). Must be called with `self.live` write
    /// guard held and NO flow shard guard held.
    pub(super) fn propagate_carry_reserve_mask_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        flow: SourceNatFlowKey,
        alloc: LiveAllocation,
        holder_mask: u128,
        shared_held: bool,
        now_ns: u64,
    ) {
        let persistent_info = resolve_carry_persistent_info(live, alloc);
        let targets = live_carry_targets(self, live);
        if targets.is_empty() {
            return;
        }
        for (target, index_map, mode) in targets {
            if holder_mask == 0 && !shared_held {
                let _ = apply_single_target_reserve(
                    &target,
                    &index_map,
                    &mode,
                    flow,
                    alloc,
                    NatHolder::Untracked,
                    persistent_info,
                    now_ns,
                    CarryPropagation::BestEffort,
                    ReserveQuarantinePolicy::ExemptSynced,
                );
            } else {
                if shared_held {
                    let _ = apply_single_target_reserve(
                        &target,
                        &index_map,
                        &mode,
                        flow,
                        alloc,
                        NatHolder::SharedAuthority,
                        persistent_info,
                        now_ns,
                        CarryPropagation::BestEffort,
                        ReserveQuarantinePolicy::ExemptSynced,
                    );
                }
                for worker in 0..MAX_NAT_HOLDER_WORKERS {
                    if holder_mask & (1u128 << worker) == 0 {
                        continue;
                    }
                    let _ = apply_single_target_reserve(
                        &target,
                        &index_map,
                        &mode,
                        flow,
                        alloc,
                        NatHolder::Worker(worker),
                        persistent_info,
                        now_ns,
                        CarryPropagation::BestEffort,
                        ReserveQuarantinePolicy::ExemptSynced,
                    );
                }
            }
        }
    }

    /// Propagate a release or rollback for `holder` into all live carry
    /// targets. Must be called with `self.live` write guard held and NO flow
    /// shard guard held.
    pub(super) fn propagate_carry_release_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        flow: SourceNatFlowKey,
        translated: TranslatedTuple,
        expected_address_only: Option<bool>,
        now_ns: u64,
        holder: NatHolder,
        rollback: bool,
    ) {
        let targets = live_carry_targets(self, live);
        for (target, _, _) in targets {
            if rollback {
                target.rollback_flow_matching_mode(
                    flow,
                    translated,
                    expected_address_only,
                    now_ns,
                    holder,
                );
            } else {
                target.release_flow_matching_mode(
                    flow,
                    translated,
                    expected_address_only,
                    now_ns,
                    holder,
                );
            }
        }
    }

    /// Propagate full eviction of a stale incumbent (clearing every holder bit
    /// that `displaced` held on `self`) into all live carry targets. Must be
    /// called with `self.live` write guard held and NO flow shard guard held.
    pub(super) fn propagate_carry_release_mask_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        flow: SourceNatFlowKey,
        displaced: LiveAllocation,
        now_ns: u64,
    ) {
        let targets = live_carry_targets(self, live);
        if targets.is_empty() {
            return;
        }
        for (target, _, _) in targets {
            if displaced.is_empty() {
                target.release_flow_matching_mode(
                    flow,
                    displaced.translated,
                    Some(displaced.address_only),
                    now_ns,
                    NatHolder::Untracked,
                );
            } else {
                if displaced.shared_held {
                    target.release_flow_matching_mode(
                        flow,
                        displaced.translated,
                        Some(displaced.address_only),
                        now_ns,
                        NatHolder::SharedAuthority,
                    );
                }
                for worker in 0..MAX_NAT_HOLDER_WORKERS {
                    if displaced.holders & (1u128 << worker) == 0 {
                        continue;
                    }
                    target.release_flow_matching_mode(
                        flow,
                        displaced.translated,
                        Some(displaced.address_only),
                        now_ns,
                        NatHolder::Worker(worker),
                    );
                }
            }
        }
    }

    /// Propagate worker retirement into all live carry targets. Must be called
    /// with `self.live` write guard held and NO flow shard guard held.
    pub(super) fn propagate_carry_retire_worker_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        worker_id: u32,
        now_ns: u64,
        port_quarantine: RetirePortQuarantine,
    ) {
        let targets = live_carry_targets(self, live);
        for (target, _, _) in targets {
            let _ = target.retire_worker_with_policy(worker_id, now_ns, port_quarantine);
        }
    }

    /// Propagate persistent-NAT clear fences AND revoke/retire matching carried
    /// leases (`cleared_keys`) into all live carry targets. Must be called with
    /// `self.live` write guard held and NO flow shard guard held.
    pub(super) fn propagate_carry_clear_persistent_leases_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        cleared_keys: &[PersistentSourceKey],
        now_ns: u64,
    ) {
        let targets = live_carry_targets(self, live);
        for (target, _, _) in targets {
            target.apply_carry_clear_persistent_leases(live, cleared_keys, now_ns);
        }
    }

    /// Propagate clear-fence replay barriers into all live carry targets.
    pub(super) fn propagate_carry_clear_fences_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        now_ns: u64,
    ) {
        let targets = live_carry_targets(self, live);
        for (target, _, _) in targets {
            target.carry_persistent_nat_clear_fences_locked(live, now_ns);
        }
    }
}

/// #10190: the exact PAT reverse identity used by the same-allocator
/// cross-domain guard. PAT allocations normally need only the per-address
/// bitmap, but an address-only reservation keys the full reverse tuple
/// (including the remote endpoint). Keeping this compact key in a count map
/// gives address-only admission an O(1) PAT-domain lookup without changing
/// the bitmap's address/port semantics.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(super) struct PatReverseKey {
    pub(super) protocol: u8,
    pub(super) translated_ip: IpAddr,
    pub(super) translated_port: u16,
    pub(super) dst_ip: IpAddr,
    pub(super) dst_port: u16,
}

impl PatReverseKey {
    pub(super) fn for_flow(flow: &SourceNatFlowKey, translated: TranslatedTuple) -> Self {
        Self {
            protocol: flow.protocol,
            translated_ip: translated.ip,
            translated_port: translated.port,
            dst_ip: flow.dst_ip,
            dst_port: flow.dst_port,
        }
    }
}

/// Owns the PAT reverse-identity map and its broad-scope count indexes.
/// Keeping these maps behind one mutation seam prevents an exact owner from
/// being published without also updating the prefix indexes used by imports.
#[derive(Debug, Default)]
pub(super) struct ReverseIdentityIndex {
    pub(super) pat_owners: FxHashMap<PatReverseKey, u32>,
    pub(super) pat_owners_by_base: FxHashMap<ReverseIdentityBaseKey, u32>,
    pub(super) pat_owners_by_host: FxHashMap<ReverseIdentityHostKey, u32>,
}

impl ReverseIdentityIndex {
    pub(super) fn publish_pat(&mut self, flow: &SourceNatFlowKey, translated: TranslatedTuple) {
        let key = PatReverseKey::for_flow(flow, translated);
        let count = self.pat_owners.entry(key).or_insert(0);
        *count = count.saturating_add(1);

        let base = ReverseIdentityBaseKey {
            protocol: key.protocol,
            translated_ip: key.translated_ip,
            translated_port: key.translated_port,
        };
        let host = ReverseIdentityHostKey {
            base,
            dst_ip: key.dst_ip,
        };
        let count = self.pat_owners_by_base.entry(base).or_insert(0);
        *count = count.saturating_add(1);
        let count = self.pat_owners_by_host.entry(host).or_insert(0);
        *count = count.saturating_add(1);
    }

    pub(super) fn retract_pat(&mut self, flow: &SourceNatFlowKey, translated: TranslatedTuple) {
        let key = PatReverseKey::for_flow(flow, translated);
        let Some(count) = self.pat_owners.get_mut(&key) else {
            return;
        };
        if *count <= 1 {
            self.pat_owners.remove(&key);
        } else {
            *count -= 1;
        }

        let base = ReverseIdentityBaseKey {
            protocol: key.protocol,
            translated_ip: key.translated_ip,
            translated_port: key.translated_port,
        };
        let host = ReverseIdentityHostKey {
            base,
            dst_ip: key.dst_ip,
        };
        if let Some(count) = self.pat_owners_by_base.get_mut(&base) {
            if *count <= 1 {
                self.pat_owners_by_base.remove(&base);
            } else {
                *count -= 1;
            }
        }
        if let Some(count) = self.pat_owners_by_host.get_mut(&host) {
            if *count <= 1 {
                self.pat_owners_by_host.remove(&host);
            } else {
                *count -= 1;
            }
        }
    }

    pub(super) fn owns_wire_identity(
        &self,
        flow: &SourceNatFlowKey,
        translated: TranslatedTuple,
    ) -> bool {
        self.pat_owners
            .contains_key(&PatReverseKey::for_flow(flow, translated))
    }

    pub(super) fn owns_exact(&self, key: &PatReverseKey) -> bool {
        self.pat_owners.contains_key(key)
    }

    pub(super) fn owns_host(&self, key: &ReverseIdentityHostKey) -> bool {
        self.pat_owners_by_host.contains_key(key)
    }

    pub(super) fn owns_base(&self, key: &ReverseIdentityBaseKey) -> bool {
        self.pat_owners_by_base.contains_key(key)
    }

    pub(super) fn base_owner_count(&self, key: &ReverseIdentityBaseKey) -> u32 {
        self.pat_owners_by_base.get(key).copied().unwrap_or(0)
    }
}
