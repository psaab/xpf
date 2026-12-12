use super::super::*;
use super::worker_command_dispatch::WorkerCommandDispatchContext;
use crate::afxdp::types::{PrewarmBatchContext, PrewarmKeyItem};

/// #18641 (B1): defense-in-depth RG-epoch + live `rg_runtime` activity check
/// on the worker before applying deferred prewarm keys.
///
/// Checks EVERY activated RG in `context.activated_rgs` (including out-of-range
/// RGs `<= 0` or `>= MAX_RG_EPOCHS`, fenced via `rg_epochs[0]` per #2466)
/// against BOTH `rg_epochs` (`Ordering::Acquire`) and live `rg_runtime.load()`.
#[inline]
fn prewarm_fence_valid(context: &PrewarmBatchContext) -> bool {
    if !crate::afxdp::shared_ops::prewarm_epochs_match(
        &context.rg_epochs.0,
        &context.activated_epochs,
    ) {
        return false;
    }
    if !context.activated_rgs.is_empty() {
        let runtime = context.rg_runtime.0.load();
        for &rg_id in &context.activated_rgs {
            if !runtime.get(&rg_id).is_some_and(|group| group.active) {
                return false;
            }
        }
    }
    true
}

/// #18641 (B1) Seat 1 CRITICAL: per-item cross-RG epoch check for split-RG
/// keys whose `owner_rg_id` is NOT one of this job's `activated_rgs`.
///
/// If a split-RG forward `F` owned by RG1 was collected during RG2's
/// activation, and RG1 subsequently demoted while RG2 stayed active, RG1's
/// epoch moved even though RG2's epoch did not — skip `F` so it cannot
/// overwrite the worker's demoted `SyncImport` copy of `F`.
#[inline]
fn prewarm_item_owner_fence_valid(
    context: &PrewarmBatchContext,
    owner_rg_id: i32,
    owner_rg_epoch: u32,
) -> bool {
    if owner_rg_id <= 0 || context.activated_rgs.contains(&owner_rg_id) {
        return true;
    }
    let idx = crate::afxdp::flow_cache::rg_epoch_index(owner_rg_id);
    context.rg_epochs.0[idx].load(Ordering::Acquire) == owner_rg_epoch
}

/// Whether `origin` would install a locally-authored row or `WorkerLocalImport`
/// (matching the exact non-cluster-synced, non-`TunOrigin` arms of
/// `SessionOrigin::worker_replica_origin`) and therefore MUST NOT be installed
/// for an RG that is currently inactive in `rg_runtime`.
///
/// Closes both the window between `DemoteOwnerRGS` fan-out and
/// `demote_shared_owner_rgs` in `update_ha_state` AND any laundering of
/// `MissingNeighborSeed`/`FabricPuntSeed` or leak of `WorkerLocalImport` onto
/// an inactive owner RG via `synced_replica_entry`.
#[inline]
fn is_local_origin_forbidden_on_inactive_rg(origin: SessionOrigin) -> bool {
    !origin.is_cluster_synced_origin() && !origin.is_local_tun_origin()
}

struct PlannedPrewarmInstall {
    entry: SyncedSessionEntry,
    clear_unowned_if_installed: bool,
    owner_rg_id: i32,
    owner_rg_epoch: u32,
}

/// #18641 (B1): apply a bounded chunk of deferred RG-activation prewarm keys
/// by reading the CURRENT shared map at apply time.
///
/// - **Defense in depth:** re-checks `rg_epochs` (`Ordering::Acquire`) and
///   live `rg_runtime` activity (including out-of-range RGs via `rg_epochs[0]`)
///   before locking `shared_sessions` and before installing each entry.
/// - **Split-RG cross-RG fence (Seat 1):** for any key owned by an RG outside
///   `context.activated_rgs`, verifies its collect-time `owner_rg_epoch` has
///   not moved and never installs any non-cluster-synced, non-`TunOrigin` row
///   (`SharedPromote`, `WorkerLocalImport`, `MissingNeighborSeed`,
///   `FabricPuntSeed`, etc.) for a currently inactive owner RG.
/// - **Live-traffic promotion & incarnation guard (Seat 2):** preserves
///   `SharedPromote` ONLY when `item.restore_shared_promote_incarnation` matches
///   the current shared row's `(session_id, generation)` (`session_id == id &&
///   (id != 0 || generation == gen)`) AND the current shared row is still
///   `SharedPromote` owned by a fenced activated RG of this batch; a
///   `SyncImport` or replacement incarnation promoted by live traffic on a
///   sibling during the deferred window installs as `WorkerLocalImport`, never
///   cloning `SharedPromote` across workers.
/// - **Resurrection & incarnation guards (#19145 Seat 1 + Seat 2):** absent
///   keys are skipped; synthesized reverse keys verify under ONE
///   `shared_sessions` lock hold that BOTH the reverse row and its forward
///   companion exist with matching derived reverse tuple AND matching
///   incarnation (`session_id`, plus `generation` when `session_id == 0`).
/// - **Non-speculative `#19030` clear (MAJOR 4):** `unowned_local_authority` is
///   cleared ONLY AFTER `handle_upsert_synced_command` installs/retains local
///   authority for that key on this worker (never speculatively before the
///   install fence).
/// - **Lock discipline:** one short `shared_sessions` lock hold per chunk,
///   released BEFORE any `handle_upsert_synced_command` / BPF steering call.
pub(in crate::afxdp::session_glue) fn handle_prewarm_keys_command(
    ctx: &mut WorkerCommandDispatchContext<'_>,
    keys: &[PrewarmKeyItem],
    context: &PrewarmBatchContext,
) {
    if keys.is_empty() || !prewarm_fence_valid(context) {
        return;
    }
    // #19046: ensure this worker table is connected to the node's live-served
    // clock registry before installing/retaining restored `SharedPromote` rows.
    ctx.sessions
        .ensure_live_served_registry(Arc::clone(&context.live_served_clocks.0));
    let planned: Vec<PlannedPrewarmInstall> = {
        let live_runtime = context.rg_runtime.0.load();
        let unowned_has_any = context.unowned_local_authority.0.has_any();
        let mut entries = Vec::with_capacity(keys.len());
        for item in keys {
            if !prewarm_item_owner_fence_valid(context, item.owner_rg_id, item.owner_rg_epoch) {
                continue;
            }
            if let Some(fwd_key) = item.forward_key.as_ref() {
                context
                    .shared
                    .0
                    .with_two_keys(&item.key, fwd_key, |current, fwd| {
                        let Some(current) = current else {
                            return;
                        };
                        let current_owner_rg = current.metadata.owner_rg_id;
                        let current_owner_active = current_owner_rg <= 0
                            || live_runtime
                                .get(&current_owner_rg)
                                .is_some_and(|group| group.active);
                        if !current_owner_active
                            && is_local_origin_forbidden_on_inactive_rg(current.origin)
                        {
                            return;
                        }
                        if !current.metadata.is_reverse {
                            return;
                        }
                        let forward_matches = fwd.is_some_and(|fwd| {
                            !fwd.metadata.is_reverse
                                && crate::session::reverse_session_key(&fwd.key, fwd.decision.nat)
                                    == item.key
                                && current.session_id == fwd.session_id
                                && (current.session_id != 0 || current.generation == fwd.generation)
                        });
                        if !forward_matches {
                            return;
                        }
                        entries.push(PlannedPrewarmInstall {
                            entry: crate::afxdp::shared_ops::synced_replica_entry(current),
                            clear_unowned_if_installed: false,
                            owner_rg_id: item.owner_rg_id,
                            owner_rg_epoch: item.owner_rg_epoch,
                        });
                    });
            } else {
                context.shared.0.with_entry(&item.key, |current| {
                    let Some(current) = current else {
                        return;
                    };
                    let current_owner_rg = current.metadata.owner_rg_id;
                    let current_owner_active = current_owner_rg <= 0
                        || live_runtime
                            .get(&current_owner_rg)
                            .is_some_and(|group| group.active);
                    if !current_owner_active
                        && is_local_origin_forbidden_on_inactive_rg(current.origin)
                    {
                        return;
                    }
                    if current.metadata.is_reverse {
                        return;
                    }
                    let preserve_shared_promote = item
                        .restore_shared_promote_incarnation
                        .is_some_and(|(id, generation)| {
                            current.session_id == id
                                && (id != 0 || current.generation == generation)
                        })
                        && current.origin == SessionOrigin::SharedPromote
                        && current_owner_active
                        && context.activated_rgs.contains(&current_owner_rg);
                    let install_entry = if preserve_shared_promote {
                        current.clone()
                    } else {
                        crate::afxdp::shared_ops::synced_replica_entry(current)
                    };
                    let clear_unowned_if_installed = preserve_shared_promote
                        && unowned_has_any
                        && !synced_entry_is_stale_replay(
                            current.origin,
                            &current.metadata,
                            ctx.forwarding,
                        );
                    entries.push(PlannedPrewarmInstall {
                        entry: install_entry,
                        clear_unowned_if_installed,
                        owner_rg_id: item.owner_rg_id,
                        owner_rg_epoch: item.owner_rg_epoch,
                    });
                });
            }
        }
        entries
    };
    for item in planned {
        if !prewarm_fence_valid(context) {
            return;
        }
        if !prewarm_item_owner_fence_valid(context, item.owner_rg_id, item.owner_rg_epoch) {
            continue;
        }
        let key_for_live = item.entry.key.clone();
        let nat_for_live = item.entry.decision.nat;
        let key_for_unowned = item
            .clear_unowned_if_installed
            .then(|| key_for_live.clone());
        super::handle_upsert_synced_command(ctx, item.entry);
        // #19046: attach the shared live-served clock to both this key and its
        // derived companion even if the upsert retained a pre-existing local
        // row of the same incarnation.
        ctx.sessions.attach_live_served_from_registry(&key_for_live);
        let companion_for_live = crate::session::reverse_session_key(&key_for_live, nat_for_live);
        ctx.sessions
            .attach_live_served_from_registry(&companion_for_live);
        if let Some(key) = key_for_unowned
            && ctx.sessions.holds_local_row(&key)
            && context.unowned_local_authority.0.has_any()
        {
            let _shared = context.shared.0.lock_shard_for(&key);
            context
                .unowned_local_authority
                .0
                .remove_under_shared_lock(&key);
        }
        if ctx.sessions.entry_with_origin(&key_for_live).is_some() {
            context
                .shared
                .0
                .mark_materialized_worker(&key_for_live, ctx.worker_id);
        }
    }
}
