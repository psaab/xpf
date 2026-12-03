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

/// #19179: retire `owner_key`'s claim on forward-wire alias `wire_key`,
/// restoring a sole surviving owner from `sessions` (already locked under
/// `shared_sessions`) or dropping the alias and ambiguity record when no
/// survivor remains.
///
/// Lock order: caller MUST hold `shared_sessions`. Acquires
/// `shared_forward_wire_sessions`, then `wire_ambiguities` (#18658), then leaf
/// indexes (`stage_counts_forward_wire_sessions`,
/// `owner_rg_indexes.forward_wire_sessions`).
pub(super) fn retire_forward_wire_alias_locked(
    sessions: &FastMap<SessionKey, SyncedSessionEntry>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    wire_key: &SessionKey,
    owner_key: &SessionKey,
    #[cfg(test)] fire_removal_hooks: bool,
) {
    // #14383: after this removal/replacement, re-resolve the wire key against
    // the survivors. The wire map holds one entry per key, so an ambiguous key
    // may currently name the retiring entry, the survivor, or nothing (the
    // survivor was displaced at publish). Exactly one survivor: restore its
    // alias and reset the ambiguity record to it, so the shared wire lookup
    // resolves again. No survivor: drop the alias and the record. Two or more
    // survivors: the key stays ambiguous and unresolvable.
    //
    // #15106/#16561: the per-wire-key owner multiset in
    // `publish_shared_session` answers in O(1); the scan below is only the
    // fail-closed fallback for unrecorded/at-ceiling state, reseeding the
    // roster.
    // #18658: the forward-wire map before `wire_ambiguities`, the one order
    // every path takes them in (see `publish_shared_session`).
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
    // Verdict: 0 = drop alias + forget, 1 = restore the sole survivor,
    // 2+ = stay ambiguous (existing semantics).
    let (survivor_key, survivor_count) = if roster_trusted {
        let first = if remaining == 1 {
            wire_ambiguities.wire_first_owner(wire_key)
        } else {
            None
        };
        (first, remaining)
    } else {
        // #16561: counted (operator-visible O(table) work).
        SHARED_WIRE_FALLBACK_SCANS.fetch_add(1, Ordering::Relaxed);
        // Legacy fallback: scan at most 2 survivors (same filter/take as
        // pre-#15106), then reseed the roster so later removals take the O(1)
        // path.
        let mut survivors = sessions
            .values()
            .filter(|candidate| {
                !candidate.metadata.is_reverse
                    && candidate.key != *owner_key
                    && forward_wire_key(&candidate.key, candidate.decision.nat) == *wire_key
            })
            .take(2);
        let survivor = survivors.next().cloned();
        let still_ambiguous = survivors.next().is_some();
        let count = match (&survivor, still_ambiguous) {
            (Some(_), true) => 2,
            (Some(_), false) => 1,
            (None, _) => 0,
        };
        // Reseed only when the scan could name every survivor (count < 2); an
        // ambiguous pair leaves the roster as found so the next removal rescans
        // rather than trusting a partial roster.
        if count < 2 {
            let owners: Vec<SessionKey> = match &survivor {
                Some(s) => vec![s.key.clone()],
                None => Vec::new(),
            };
            wire_ambiguities.reset_wire_owners(wire_key.clone(), &owners);
        }
        (survivor.map(|s| s.key), count)
    };
    let still_ambiguous = survivor_count >= 2;
    match survivor_key {
        Some(survivor_key) if !still_ambiguous => {
            // Fetch the full surviving entry by key from `shared_sessions`
            // (still held) instead of scanning its values.
            match sessions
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
                    // Roster named an owner no longer in `shared_sessions` (or
                    // no longer mapping to `wire_key`): fail closed — drop only
                    // the retiring entry's own alias and forget the wire record
                    // (#9679).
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
            // No survivor, or still ambiguous: only the retiring entry's own
            // alias may be deleted (#9679 ownership discipline).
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
}

/// #19179: retire obsolete reverse-NAT and forward-wire aliases left behind
/// when `publish_shared_session` replaces a forward canonical row `previous`
/// with `entry` under a different translation (or with a reverse/untranslated
/// row). Caller holds `shared_sessions` with `entry` already installed.
pub(super) fn retire_replaced_forward_aliases_locked(
    sessions: &FastMap<SessionKey, SyncedSessionEntry>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    previous: &SyncedSessionEntry,
    entry: &SyncedSessionEntry,
) {
    if !entry.metadata.is_reverse && previous.decision.nat == entry.decision.nat {
        return;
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
            sessions,
            shared_forward_wire_sessions,
            shared_owner_rg_indexes,
            &old_wire_key,
            &previous.key,
            #[cfg(test)]
            false,
        );
    }
}
