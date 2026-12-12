use super::*;

/// #9679: remove `alias` from a single-value shared alias map only while it
/// still names `owner`.
///
/// The NAT reverse-alias and forward-wire maps hold ONE entry per alias key, and
/// `publish_shared_session` overwrites a colliding session's alias (counted by
/// `record_shared_nat_displacement`). Deriving the removed session's alias keys
/// and deleting whatever sits there therefore deleted the SURVIVOR's alias
/// whenever the removed session had been displaced. A worker with no local copy
/// of the survivor then missed both lookups and sent its replies to new-flow
/// adjudication.
pub(super) fn remove_shared_alias_owned_by(
    aliases: &mut FastMap<SessionKey, SyncedSessionEntry>,
    alias: &SessionKey,
    owner: &SessionKey,
) -> Option<SyncedSessionEntry> {
    if aliases
        .get(alias)
        .is_some_and(|stored| &stored.key == owner)
    {
        aliases.remove(alias)
    } else {
        None
    }
}

fn drop_owned_forward_wire_alias(
    forward_wire_sessions: &mut FastMap<SessionKey, SyncedSessionEntry>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    wire_key: &SessionKey,
    owner_key: &SessionKey,
) {
    if let Some(removed) = remove_shared_alias_owned_by(forward_wire_sessions, wire_key, owner_key)
    {
        super::update_stage_counts_entry_key_index(
            &shared_owner_rg_indexes.stage_counts_forward_wire_sessions,
            wire_key,
            Some(&removed),
            None,
        );
        remove_owner_rg_index_entry(
            &shared_owner_rg_indexes.forward_wire_sessions,
            removed.metadata.owner_rg_id,
            wire_key,
        );
    }
}

/// #18792: post-unlock continuation for `retire_forward_wire_alias_locked` when
/// the sole surviving owner (or an untrusted-roster fallback scan) lives in a
/// different `ShardedSharedSessions` shard than the retiring `owner_key`.
///
/// Running the continuation AFTER releasing the retiring key's shard lock keeps
/// every shard-to-wire-map lock chain strictly 1-shard-at-a-time in the single
/// canonical order (`shared_sessions[s]` -> `shared_forward_wire_sessions` ->
/// `wire_ambiguities`), with zero cross-shard lock nesting.
pub(super) enum WireAliasRetireFollowup {
    Done,
    RestoreSurvivor {
        wire_key: SessionKey,
        owner_key: SessionKey,
        survivor_key: SessionKey,
    },
    FallbackScan {
        wire_key: SessionKey,
        owner_key: SessionKey,
    },
}

/// #19179 / #18792: retire `owner_key`'s claim on forward-wire alias `wire_key`,
/// restoring a sole surviving owner from `owner_shard` when it shares the same
/// shard, or returning a `WireAliasRetireFollowup` to run immediately after
/// dropping `owner_shard`.
///
/// Lock order: caller MUST hold `shared_sessions` shard `owner_shard_idx`.
/// Acquires `shared_forward_wire_sessions`, then `wire_ambiguities` (#18658),
/// then leaf indexes (`stage_counts_forward_wire_sessions`,
/// `owner_rg_indexes.forward_wire_sessions`).
pub(super) fn retire_forward_wire_alias_locked(
    shared_sessions: &Arc<ShardedSharedSessions>,
    owner_shard_idx: usize,
    owner_shard: &FastMap<SessionKey, SyncedSessionEntry>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    wire_key: &SessionKey,
    owner_key: &SessionKey,
    #[cfg(test)] fire_removal_hooks: bool,
) -> WireAliasRetireFollowup {
    #[cfg(test)]
    if fire_removal_hooks {
        super::wire_lock_order_18658_tests::removal_before_wire_locks(wire_key);
    }
    let mut forward_wire_sessions = lock_shared_recover(shared_forward_wire_sessions);
    #[cfg(test)]
    if fire_removal_hooks {
        super::wire_lock_order_18658_tests::removal_between_wire_locks(
            wire_key,
            shared_forward_wire_sessions,
            &shared_owner_rg_indexes.wire_ambiguities,
        );
    }
    let mut wire_ambiguities = lock_shared_recover(&shared_owner_rg_indexes.wire_ambiguities);
    let roster_before = wire_ambiguities.wire_owner_count(wire_key);
    let remaining = wire_ambiguities.remove_wire_owner(wire_key, owner_key);
    // #16561: trust the roster on its own live state, not the alias saturation
    // (see types/session_index.rs).
    let roster_trusted = wire_ambiguities.wire_roster_trusted_for_removal()
        && roster_before > 0
        && remaining == roster_before - 1;
    if !roster_trusted {
        // Drop the retiring owner's own alias now (#9679), then run the
        // cross-shard fallback scan after releasing `owner_shard` (#18792).
        drop_owned_forward_wire_alias(
            &mut forward_wire_sessions,
            shared_owner_rg_indexes,
            wire_key,
            owner_key,
        );
        return WireAliasRetireFollowup::FallbackScan {
            wire_key: wire_key.clone(),
            owner_key: owner_key.clone(),
        };
    }
    let survivor_key = if remaining == 1 {
        wire_ambiguities.wire_first_owner(wire_key)
    } else {
        None
    };
    let still_ambiguous = remaining >= 2;
    match survivor_key {
        Some(survivor_key) if !still_ambiguous => {
            if shared_sessions.shard_index(&survivor_key) != owner_shard_idx {
                // Sole survivor lives in a different shard: drop retiring
                // owner's alias now and restore the survivor after unlocking
                // `owner_shard` so we never nest two shard locks with wire maps.
                drop_owned_forward_wire_alias(
                    &mut forward_wire_sessions,
                    shared_owner_rg_indexes,
                    wire_key,
                    owner_key,
                );
                return WireAliasRetireFollowup::RestoreSurvivor {
                    wire_key: wire_key.clone(),
                    owner_key: owner_key.clone(),
                    survivor_key,
                };
            }
            match owner_shard
                .get(&survivor_key)
                .filter(|survivor| {
                    !survivor.metadata.is_reverse
                        && forward_wire_key(&survivor.key, survivor.decision.nat) == *wire_key
                })
                .cloned()
            {
                Some(survivor) => {
                    let previous = forward_wire_sessions.insert(wire_key.clone(), survivor.clone());
                    let previous_owner_rg = previous
                        .as_ref()
                        .map(|existing| existing.metadata.owner_rg_id);
                    super::update_stage_counts_entry_key_index(
                        &shared_owner_rg_indexes.stage_counts_forward_wire_sessions,
                        wire_key,
                        previous.as_ref(),
                        Some(&survivor),
                    );
                    update_owner_rg_index(
                        &shared_owner_rg_indexes.forward_wire_sessions,
                        wire_key,
                        previous_owner_rg,
                        survivor.metadata.owner_rg_id,
                    );
                    wire_ambiguities.reset_to_owner(wire_key.clone(), survivor.key.clone());
                }
                None => {
                    drop_owned_forward_wire_alias(
                        &mut forward_wire_sessions,
                        shared_owner_rg_indexes,
                        wire_key,
                        owner_key,
                    );
                    wire_ambiguities.reset_wire_owners(wire_key.clone(), &[]);
                    wire_ambiguities.forget(wire_key);
                }
            }
        }
        _ => {
            drop_owned_forward_wire_alias(
                &mut forward_wire_sessions,
                shared_owner_rg_indexes,
                wire_key,
                owner_key,
            );
            if !still_ambiguous {
                wire_ambiguities.forget(wire_key);
            }
        }
    }
    WireAliasRetireFollowup::Done
}

/// #18792: complete any cross-shard survivor restore or fallback scan returned
/// by `retire_forward_wire_alias_locked` AFTER the caller has dropped its
/// `shared_sessions` shard lock.
pub(super) fn complete_retire_forward_wire_alias_followup(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    followup: WireAliasRetireFollowup,
) {
    match followup {
        WireAliasRetireFollowup::Done => {}
        WireAliasRetireFollowup::RestoreSurvivor {
            wire_key,
            owner_key,
            survivor_key,
        } => {
            // Canonical lock order: survivor shard -> forward_wire_sessions -> wire_ambiguities.
            let survivor_shard = shared_sessions.lock_shard_for(&survivor_key);
            let mut forward_wire_sessions = lock_shared_recover(shared_forward_wire_sessions);
            let mut wire_ambiguities =
                lock_shared_recover(&shared_owner_rg_indexes.wire_ambiguities);
            // Re-verify under the wire locks that `survivor_key` is still the
            // sole owner (a concurrent publish or removal may have changed it).
            if wire_ambiguities.wire_owner_count(&wire_key) != 1
                || wire_ambiguities.wire_first_owner(&wire_key).as_ref() != Some(&survivor_key)
            {
                return;
            }
            match survivor_shard
                .get(&survivor_key)
                .filter(|survivor| {
                    !survivor.metadata.is_reverse
                        && forward_wire_key(&survivor.key, survivor.decision.nat) == wire_key
                })
                .cloned()
            {
                Some(survivor) => {
                    let previous = forward_wire_sessions.insert(wire_key.clone(), survivor.clone());
                    let previous_owner_rg = previous
                        .as_ref()
                        .map(|existing| existing.metadata.owner_rg_id);
                    super::update_stage_counts_entry_key_index(
                        &shared_owner_rg_indexes.stage_counts_forward_wire_sessions,
                        &wire_key,
                        previous.as_ref(),
                        Some(&survivor),
                    );
                    update_owner_rg_index(
                        &shared_owner_rg_indexes.forward_wire_sessions,
                        &wire_key,
                        previous_owner_rg,
                        survivor.metadata.owner_rg_id,
                    );
                    wire_ambiguities.reset_to_owner(wire_key, survivor.key);
                }
                None => {
                    drop_owned_forward_wire_alias(
                        &mut forward_wire_sessions,
                        shared_owner_rg_indexes,
                        &wire_key,
                        &owner_key,
                    );
                    wire_ambiguities.reset_wire_owners(wire_key.clone(), &[]);
                    wire_ambiguities.forget(&wire_key);
                }
            }
        }
        WireAliasRetireFollowup::FallbackScan {
            wire_key,
            owner_key,
        } => {
            // #16561: counted (operator-visible O(table) work).
            SHARED_WIRE_FALLBACK_SCANS.fetch_add(1, Ordering::Relaxed);
            // Scan shards one at a time collecting at most 2 survivors.
            let mut found: Vec<SessionKey> = Vec::with_capacity(2);
            for idx in 0..shared_sessions.shard_count() {
                if found.len() >= 2 {
                    break;
                }
                let shard = shared_sessions.lock_shard(idx);
                for candidate in shard.values() {
                    if !candidate.metadata.is_reverse
                        && candidate.key != owner_key
                        && forward_wire_key(&candidate.key, candidate.decision.nat) == wire_key
                    {
                        found.push(candidate.key.clone());
                        if found.len() >= 2 {
                            break;
                        }
                    }
                }
            }
            match found.as_slice() {
                [survivor_key] => {
                    let survivor_shard = shared_sessions.lock_shard_for(survivor_key);
                    let mut forward_wire_sessions =
                        lock_shared_recover(shared_forward_wire_sessions);
                    let mut wire_ambiguities =
                        lock_shared_recover(&shared_owner_rg_indexes.wire_ambiguities);
                    // Only reseed/restore if another concurrent publish hasn't
                    // already made this key multi-owner.
                    if wire_ambiguities.wire_owner_count(&wire_key) >= 2 {
                        return;
                    }
                    if let Some(survivor) = survivor_shard
                        .get(survivor_key)
                        .filter(|s| {
                            !s.metadata.is_reverse
                                && forward_wire_key(&s.key, s.decision.nat) == wire_key
                        })
                        .cloned()
                    {
                        wire_ambiguities
                            .reset_wire_owners(wire_key.clone(), std::slice::from_ref(&survivor.key));
                        let previous =
                            forward_wire_sessions.insert(wire_key.clone(), survivor.clone());
                        let previous_owner_rg = previous
                            .as_ref()
                            .map(|existing| existing.metadata.owner_rg_id);
                        super::update_stage_counts_entry_key_index(
                            &shared_owner_rg_indexes.stage_counts_forward_wire_sessions,
                            &wire_key,
                            previous.as_ref(),
                            Some(&survivor),
                        );
                        update_owner_rg_index(
                            &shared_owner_rg_indexes.forward_wire_sessions,
                            &wire_key,
                            previous_owner_rg,
                            survivor.metadata.owner_rg_id,
                        );
                        wire_ambiguities.reset_to_owner(wire_key, survivor.key);
                    } else {
                        wire_ambiguities.reset_wire_owners(wire_key.clone(), &[]);
                        wire_ambiguities.forget(&wire_key);
                    }
                }
                [] => {
                    let mut forward_wire_sessions =
                        lock_shared_recover(shared_forward_wire_sessions);
                    let mut wire_ambiguities =
                        lock_shared_recover(&shared_owner_rg_indexes.wire_ambiguities);
                    if wire_ambiguities.wire_owner_count(&wire_key) == 0
                        && !forward_wire_sessions.contains_key(&wire_key)
                    {
                        wire_ambiguities.reset_wire_owners(wire_key.clone(), &[]);
                        wire_ambiguities.forget(&wire_key);
                    } else if wire_ambiguities.wire_owner_count(&wire_key) == 0 {
                        drop_owned_forward_wire_alias(
                            &mut forward_wire_sessions,
                            shared_owner_rg_indexes,
                            &wire_key,
                            &owner_key,
                        );
                        if !forward_wire_sessions.contains_key(&wire_key) {
                            wire_ambiguities.reset_wire_owners(wire_key.clone(), &[]);
                            wire_ambiguities.forget(&wire_key);
                        }
                    }
                }
                _ => {
                    // 2+ survivors: stay ambiguous; leave roster untouched so
                    // later removals rescan rather than trusting a partial roster.
                }
            }
        }
    }
}

/// #19179: retire obsolete reverse-NAT and forward-wire aliases left behind
/// when `publish_shared_session` replaces a forward canonical row `previous`
/// with `entry` under a different translation (or with a reverse/untranslated
/// row). Caller holds `shared_sessions` shard `owner_shard_idx` with `entry`
/// already installed.
pub(super) fn retire_replaced_forward_aliases_locked(
    shared_sessions: &Arc<ShardedSharedSessions>,
    owner_shard_idx: usize,
    owner_shard: &FastMap<SessionKey, SyncedSessionEntry>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    previous: &SyncedSessionEntry,
    entry: &SyncedSessionEntry,
) -> WireAliasRetireFollowup {
    if !entry.metadata.is_reverse && previous.decision.nat == entry.decision.nat {
        return WireAliasRetireFollowup::Done;
    }
    let old_reverse_wire = reverse_session_key(&previous.key, previous.decision.nat);
    let old_reverse_canonical = reverse_canonical_key(&previous.key, previous.decision.nat);
    let new_reverse_wire =
        (!entry.metadata.is_reverse).then(|| reverse_session_key(&entry.key, entry.decision.nat));
    let new_reverse_canonical = (!entry.metadata.is_reverse)
        .then(|| reverse_canonical_key(&entry.key, entry.decision.nat));
    let retire_rev_wire = new_reverse_wire.as_ref() != Some(&old_reverse_wire)
        && new_reverse_canonical.as_ref() != Some(&old_reverse_wire);
    let retire_rev_canonical = old_reverse_canonical != old_reverse_wire
        && new_reverse_wire.as_ref() != Some(&old_reverse_canonical)
        && new_reverse_canonical.as_ref() != Some(&old_reverse_canonical);
    if retire_rev_wire || retire_rev_canonical {
        let mut nat_sessions = lock_shared_recover(shared_nat_sessions);
        if retire_rev_wire
            && let Some(removed) =
                remove_shared_alias_owned_by(&mut nat_sessions, &old_reverse_wire, &previous.key)
        {
            remove_owner_rg_index_entry(
                &shared_owner_rg_indexes.nat_sessions,
                removed.metadata.owner_rg_id,
                &old_reverse_wire,
            );
        }
        if retire_rev_canonical
            && let Some(removed) = remove_shared_alias_owned_by(
                &mut nat_sessions,
                &old_reverse_canonical,
                &previous.key,
            )
        {
            remove_owner_rg_index_entry(
                &shared_owner_rg_indexes.nat_sessions,
                removed.metadata.owner_rg_id,
                &old_reverse_canonical,
            );
        }
    }
    let old_rev_wire_match = crate::session::reverse_match_key(&old_reverse_wire);
    let old_rev_canonical_match = crate::session::reverse_match_key(&old_reverse_canonical);
    let new_rev_wire_match = new_reverse_wire
        .as_ref()
        .map(crate::session::reverse_match_key);
    let new_rev_canonical_match = new_reverse_canonical
        .as_ref()
        .map(crate::session::reverse_match_key);
    let forget_rev_wire = new_rev_wire_match.as_ref() != Some(&old_rev_wire_match)
        && new_rev_canonical_match.as_ref() != Some(&old_rev_wire_match);
    let forget_rev_canonical = old_rev_canonical_match != old_rev_wire_match
        && new_rev_wire_match.as_ref() != Some(&old_rev_canonical_match)
        && new_rev_canonical_match.as_ref() != Some(&old_rev_canonical_match);
    if forget_rev_wire || forget_rev_canonical {
        let mut ambiguities = lock_shared_recover(&shared_owner_rg_indexes.nat_ambiguities);
        if forget_rev_wire {
            ambiguities.forget_owner(&old_rev_wire_match, &previous.key);
        }
        if forget_rev_canonical {
            ambiguities.forget_owner(&old_rev_canonical_match, &previous.key);
        }
    }
    let old_wire_key = forward_wire_key(&previous.key, previous.decision.nat);
    let new_wire_key = (!entry.metadata.is_reverse)
        .then(|| forward_wire_key(&entry.key, entry.decision.nat))
        .filter(|wire| *wire != entry.key);
    if old_wire_key != previous.key && new_wire_key.as_ref() != Some(&old_wire_key) {
        retire_forward_wire_alias_locked(
            shared_sessions,
            owner_shard_idx,
            owner_shard,
            shared_forward_wire_sessions,
            shared_owner_rg_indexes,
            &old_wire_key,
            &previous.key,
            #[cfg(test)]
            false,
        )
    } else {
        WireAliasRetireFollowup::Done
    }
}

/// #18792: release the coordinator's `NatHolder::SharedAuthority` hold (plus
/// `CoordinatorImported` persistent hold, if owned) for a shared forward row
/// that was actually removed from `shared_sessions` (`SharedRemoval::Removed`).
///
/// Self-gated on `!entry.metadata.is_reverse` and non-alias
/// (`!crate::session::is_forward_wire_alias(&entry.key, entry.decision.nat)`).
/// Over-release-safe: if any `NatHolder::Worker(w)` bit remains set, clearing
/// `shared_held` preserves the port until the last worker releases its hold.
/// Returns whether either SNAT or NAT64 actually freed the underlying port.
pub(in crate::afxdp) fn release_removed_shared_forward_authority(
    forwarding: &ForwardingState,
    entry: &SyncedSessionEntry,
    now_ns: u64,
) -> bool {
    if entry.metadata.is_reverse
        || crate::session::is_forward_wire_alias(&entry.key, entry.decision.nat)
    {
        return false;
    }
    let snat_freed = match entry.persistent_lease_hold {
        Some(hold) if hold.owner == crate::nat::PersistentLeaseOwner::CoordinatorImported => {
            crate::nat::release_synced_source_nat_allocation_shared_authority_with_hold(
                &forwarding.iface_nat_allocators,
                &forwarding.source_nat_rules,
                &entry.key,
                entry.decision.nat,
                false,
                now_ns,
                Some(hold),
            )
        }
        _ => crate::nat::release_synced_source_nat_allocation_shared_authority_preserving_persistent_hold(
            &forwarding.iface_nat_allocators,
            &forwarding.source_nat_rules,
            &entry.key,
            entry.decision.nat,
            false,
            now_ns,
        ),
    };
    let nat64_freed = crate::nat64::release_synced_nat64_allocation_shared_authority(
        &forwarding.nat64,
        &entry.key,
        entry.decision.nat,
        false,
        now_ns,
    );
    snat_freed || nat64_freed
}
