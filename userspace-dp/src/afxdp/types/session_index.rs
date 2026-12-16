use super::*;
use crate::hot_hash_seed::HotPathSeededState;
use crate::session::{BareSessionTuple, SessionScope};
use std::collections::{HashMap, HashSet};
/// #19405: node-local maps/sets in `afxdp` use the per-process keyed
/// [`HotPathSeededState`] so attacker-controllable keys (`SessionKey` in
/// `SessionManager.{synced, nat, forward_wire}`, `OwnerRgSessionIndex`,
/// `SharedNatAmbiguityIndex`, `SharedServedAliasIndex`, `SharedEntryKeyIndex`,
/// `UnownedLocalAuthorityIndex`, steering/neighbor tables, etc.) cannot be
/// precomputed offline into O(N) `FxBuildHasher` collision chains under global
/// or sharded mutexes.
pub(in crate::afxdp) type FastMap<K, V> = HashMap<K, V, HotPathSeededState>;
pub(in crate::afxdp) type FastSet<T> = HashSet<T, HotPathSeededState>;
pub(in crate::afxdp) type OwnerRgSessionIndex = FastMap<i32, FastSet<SessionKey>>;
/// Per-wire-key owner multiset payload (#15106): the live forward owners
/// claiming one shared alias key, in publish order. Inline capacity 2 so
/// the common zero-/one-owner cases never heap-allocate a roster.
pub(in crate::afxdp) type WireOwnerRoster = smallvec::SmallVec<[SessionKey; 2]>;
/// Wire/catalogue-side key -> live owner roster (#15106).
pub(in crate::afxdp) type WireOwnerMultiset = FastMap<SessionKey, WireOwnerRoster>;
/// #19305: arena node in the intrusive doubly-linked FIFO of unrecorded
/// `(alias, owner)` claims. Every live queued claim owns one arena slot;
/// removals unlink directly by index in O(1) worst-case with zero tombstones
/// and zero compaction spikes.
struct UnrecordedNode {
    key: SessionKey,
    owner: SessionKey,
    prev: Option<usize>,
    next: Option<usize>,
}

/// #19305: per-alias index of live queued owners -> intrusive arena node index.
/// Inline `One` avoids heap allocation for the common single-owner alias;
/// `Many` uses `FastMap` (`HotPathSeededState`) so multi-owner collisions on
/// one alias stay O(1) and keyed-hash protected (#19405).
enum UnrecordedOwners {
    One(SessionKey, usize),
    Many(FastMap<SessionKey, usize>),
}

impl UnrecordedOwners {
    fn contains(&self, owner: &SessionKey) -> bool {
        match self {
            Self::One(existing, _) => existing == owner,
            Self::Many(owners) => owners.contains_key(owner),
        }
    }

    fn insert(&mut self, owner: SessionKey, idx: usize) -> bool {
        let replacement = match self {
            Self::One(existing, _) if *existing == owner => return false,
            Self::One(existing, existing_idx) => {
                let mut owners = FastMap::default();
                owners.insert(existing.clone(), *existing_idx);
                owners.insert(owner, idx);
                Some(Self::Many(owners))
            }
            Self::Many(owners) => {
                if owners.contains_key(&owner) {
                    return false;
                }
                owners.insert(owner, idx);
                None
            }
        };
        if let Some(replacement) = replacement {
            *self = replacement;
        }
        true
    }

    /// Remove `owner` and return `(removed_node_idx, now_empty)`.
    fn remove(&mut self, owner: &SessionKey) -> (Option<usize>, bool) {
        let (removed_idx, empty, collapse_to) = match self {
            Self::One(existing, idx) => {
                return if existing == owner {
                    (Some(*idx), true)
                } else {
                    (None, false)
                };
            }
            Self::Many(owners) => {
                let Some(idx) = owners.remove(owner) else {
                    return (None, false);
                };
                let empty = owners.is_empty();
                let collapse = (owners.len() == 1).then(|| {
                    let (k, &i) = owners.iter().next().expect("one owner remains");
                    (k.clone(), i)
                });
                (Some(idx), empty, collapse)
            }
        };
        if let Some((only_owner, only_idx)) = collapse_to {
            *self = Self::One(only_owner, only_idx);
        }
        (removed_idx, empty)
    }

    fn for_each_idx(&self, mut f: impl FnMut(usize)) {
        match self {
            Self::One(_, idx) => f(*idx),
            Self::Many(owners) => {
                for &idx in owners.values() {
                    f(idx);
                }
            }
        }
    }
}

/// Bounded live history of reverse aliases. Domain-neutral owners let an
/// unstamped fabric reply reject a tuple that exists in multiple routing
/// instances. Once the live bound is reached, every such exception fails
/// closed until removals bring the live population back below the bound
/// (#15104: saturation is computed from the live size, never latched).
pub(in crate::afxdp) struct SharedNatAmbiguityIndex {
    aliases: FastMap<SessionKey, Option<SessionKey>>,
    /// #15106/#16561: per-wire-key live-owner multiset. Its LOCK is shared
    /// with `aliases` (the same mutex), so observe/remove and ambiguity
    /// state move together. The roster is NOT capped at the alias bound:
    /// its capacity is the shared-session ceiling (see `MAX_WIRE_KEYS`),
    /// so a roster that recorded every owner stays exact for every
    /// population the shared map can actually hold. Trust is a function
    /// of the LIVE population (#16561): a `wire_saturated` latch that
    /// never resets short of a full stop is forbidden — the only
    /// untrusted state is a live population at/above the roster ceiling,
    /// which removals clear without a helper restart (#15104 rule).
    wire_owners: WireOwnerMultiset,
    // #15104: per-alias owner multiset. `aliases` alone cannot tell a
    // removal whether another live forward entry still maps to the same
    // alias, so publish/remove maintain this count and `forget_owner`
    // drops the alias record only when its last owner leaves. Owners are
    // counted per (alias, owner) pair: re-publishing the same owner for
    // the same alias does not inflate the count.
    owners: FastMap<SessionKey, FastMap<SessionKey, u32>>,
    /// #16564/#19305: bounded intrusive arena doubly-linked FIFO of live
    /// `(alias, owner)` claims refused while saturated. Arena capacity is
    /// strictly capped at `MAX_UNRECORDED` (16,384): `unrecorded_live +
    /// unrecorded_free.len() == unrecorded_nodes.len() <= MAX_UNRECORDED`.
    /// Deletions unlink by index in O(1) worst-case, so every head pop hits a
    /// live entry on step 1 with zero tombstones and zero compaction pauses.
    unrecorded_nodes: Vec<Option<UnrecordedNode>>,
    unrecorded_free: Vec<usize>,
    unrecorded_head: Option<usize>,
    unrecorded_tail: Option<usize>,
    /// #19305: per-alias index of live queued owners -> arena node index.
    /// Replaces `unrecorded_set` and linear scans in `dequeue_unrecorded`,
    /// `remember`, and `forget`.
    unrecorded_by_key: FastMap<SessionKey, UnrecordedOwners>,
    /// #19305: exact count of live queued `(alias, owner)` claims in
    /// `unrecorded_nodes` / `unrecorded_by_key` (always `<= MAX_UNRECORDED`).
    unrecorded_live: usize,
}

impl Default for SharedNatAmbiguityIndex {
    fn default() -> Self {
        Self {
            aliases: FastMap::default(),
            wire_owners: WireOwnerMultiset::default(),
            owners: FastMap::default(),
            unrecorded_nodes: Vec::new(),
            unrecorded_free: Vec::new(),
            unrecorded_head: None,
            unrecorded_tail: None,
            unrecorded_by_key: FastMap::default(),
            unrecorded_live: 0,
        }
    }
}

/// #16561 test seam: live wire-key population at/above this bound makes
/// the roster untrusted. Production always uses `MAX_WIRE_KEYS`; a test
/// override lets cells exercise the live saturation/recovery boundary
/// without publishing 2M sessions.
#[cfg(test)]
pub(in crate::afxdp) static WIRE_KEY_CAP_OVERRIDE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

impl SharedNatAmbiguityIndex {
    const MAX_KEYS: usize = 16_384;
    /// #16564: hard cap on the unrecorded-claims FIFO, equal to the alias
    /// bound. A deeper queue could never drain (each entry needs a free
    /// alias slot), so claims past the cap are shed — they keep failing
    /// closed, exactly as before this change.
    const MAX_UNRECORDED: usize = Self::MAX_KEYS;

    /// #16561: roster capacity, DECOUPLED from the alias cap above. The
    /// alias index fails closed at 16,384 live keys (#15104); the wire
    /// The wire roster must stay exact for every population the shared session
    /// map supports. Its bound covers the aggregate local-plus-peer population:
    /// the map cap is `3 * REPLICATED_NODE_SESSION_CEILING`, N local rows plus
    /// up to 2N imported forward/reverse rows (see `synced_import_cap_for`).
    /// The roster counts DISTINCT WIRE KEYS, at most one per live forward, so
    /// this generous static bound remains 16 times the ceiling without a
    /// runtime worker count; above it the roster fails closed from the LIVE
    /// size (see `wire_saturated`), never from a latch.
    pub(in crate::afxdp) const MAX_WIRE_KEYS: usize =
        16 * crate::session::REPLICATED_NODE_SESSION_CEILING;
    pub(in crate::afxdp) fn wire_key_cap(&self) -> usize {
        #[cfg(test)]
        {
            let override_cap = WIRE_KEY_CAP_OVERRIDE.load(std::sync::atomic::Ordering::Relaxed);
            if override_cap != 0 {
                return override_cap;
            }
        }
        Self::MAX_WIRE_KEYS
    }

    /// #16561: roster saturation as a function of the LIVE population —
    /// the roster holds a distinct wire key per live NAT'd forward, so
    /// it is saturated exactly while that population is at/above the
    /// roster ceiling. Removals drop the population and the roster
    /// recovers with no latch, no reseed and no helper restart (the
    /// #15104 rule that the old `wire_saturated` latch violated).
    pub(in crate::afxdp) fn wire_saturated(&self) -> bool {
        self.wire_owners.len() >= self.wire_key_cap()
    }

    /// Live distinct wire keys recorded in the roster (gauge/test).
    pub(in crate::afxdp) fn wire_key_len(&self) -> usize {
        self.wire_owners.len()
    }

    /// #15104: saturation is a function of the LIVE population. A live
    /// population at or above `MAX_KEYS` fails closed; once removals drop
    /// it below the bound the index recovers without a helper restart.
    pub(in crate::afxdp) fn saturated(&self) -> bool {
        self.aliases.len() >= Self::MAX_KEYS
    }

    pub(in crate::afxdp) fn len(&self) -> usize {
        self.aliases.len()
    }

    /// #16564: count of live claims still waiting for alias capacity
    /// (test/diagnostic gauge).
    #[cfg(test)]
    pub(in crate::afxdp) fn unrecorded_len(&self) -> usize {
        self.unrecorded_live
    }

    fn push_unrecorded_node(&mut self, key: SessionKey, owner: SessionKey) -> usize {
        let prev = self.unrecorded_tail;
        let node = UnrecordedNode {
            key,
            owner,
            prev,
            next: None,
        };
        let idx = if let Some(slot) = self.unrecorded_free.pop() {
            debug_assert!(self.unrecorded_nodes[slot].is_none());
            self.unrecorded_nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.unrecorded_nodes.len();
            self.unrecorded_nodes.push(Some(node));
            slot
        };
        if let Some(prev_idx) = prev {
            self.unrecorded_nodes[prev_idx]
                .as_mut()
                .expect("tail node must exist")
                .next = Some(idx);
        } else {
            debug_assert!(self.unrecorded_head.is_none());
            self.unrecorded_head = Some(idx);
        }
        self.unrecorded_tail = Some(idx);
        self.unrecorded_live += 1;
        idx
    }

    fn unlink_unrecorded_node(&mut self, idx: usize) -> UnrecordedNode {
        let node = self.unrecorded_nodes[idx]
            .take()
            .expect("unrecorded node must exist");
        match node.prev {
            Some(prev_idx) => {
                self.unrecorded_nodes[prev_idx]
                    .as_mut()
                    .expect("prev node must exist")
                    .next = node.next;
            }
            None => {
                debug_assert_eq!(self.unrecorded_head, Some(idx));
                self.unrecorded_head = node.next;
            }
        }
        match node.next {
            Some(next_idx) => {
                self.unrecorded_nodes[next_idx]
                    .as_mut()
                    .expect("next node must exist")
                    .prev = node.prev;
            }
            None => {
                debug_assert_eq!(self.unrecorded_tail, Some(idx));
                self.unrecorded_tail = node.prev;
            }
        }
        self.unrecorded_free.push(idx);
        self.unrecorded_live -= 1;
        node
    }

    fn pop_unrecorded_front(&mut self) -> Option<UnrecordedNode> {
        let head = self.unrecorded_head?;
        Some(self.unlink_unrecorded_node(head))
    }

    fn enqueue_unrecorded(&mut self, key: &SessionKey, owner: &SessionKey) {
        if self.unrecorded_live >= Self::MAX_UNRECORDED {
            return;
        }
        if self
            .unrecorded_by_key
            .get(key)
            .is_some_and(|owners| owners.contains(owner))
        {
            return;
        }
        let idx = self.push_unrecorded_node(key.clone(), owner.clone());
        match self.unrecorded_by_key.get_mut(key) {
            Some(owners) => {
                let inserted = owners.insert(owner.clone(), idx);
                debug_assert!(inserted);
            }
            None => {
                self.unrecorded_by_key
                    .insert(key.clone(), UnrecordedOwners::One(owner.clone(), idx));
            }
        }
    }

    fn dequeue_unrecorded(&mut self, key: &SessionKey, owner: &SessionKey) {
        if self.unrecorded_live == 0 {
            return;
        }
        let Some(owners) = self.unrecorded_by_key.get_mut(key) else {
            return;
        };
        let (removed_idx, empty) = owners.remove(owner);
        if empty {
            self.unrecorded_by_key.remove(key);
        }
        if let Some(idx) = removed_idx {
            let _ = self.unlink_unrecorded_node(idx);
        }
    }

    fn remove_all_unrecorded_for_key(&mut self, key: &SessionKey) {
        if self.unrecorded_live == 0 {
            return;
        }
        let Some(removed) = self.unrecorded_by_key.remove(key) else {
            return;
        };
        removed.for_each_idx(|idx| {
            let _ = self.unlink_unrecorded_node(idx);
        });
    }

    /// #16564/#19305: insert alias records for claims that were refused while
    /// saturated, using only the alias capacity that is currently free.
    /// Pops live nodes directly from the intrusive FIFO head while
    /// `!self.saturated()` in strictly O(1) worst-case per freed slot (zero
    /// tombstones, zero compaction passes). Each candidate is revalidated
    /// against the live `owners` multiset: multi-owner aliases are inserted
    /// ambiguous (`None`), and any remaining twin queued claims for that alias
    /// are unlinked immediately.
    fn backfill_unrecorded(&mut self) {
        if self.unrecorded_live == 0 || self.saturated() {
            return;
        }
        while !self.saturated() {
            let Some(UnrecordedNode { key, owner, .. }) = self.pop_unrecorded_front() else {
                debug_assert_eq!(self.unrecorded_live, 0);
                break;
            };
            let mut more_for_key = false;
            if let Some(owners) = self.unrecorded_by_key.get_mut(&key) {
                let (removed_idx, empty) = owners.remove(&owner);
                debug_assert!(removed_idx.is_some());
                if empty {
                    self.unrecorded_by_key.remove(&key);
                } else {
                    more_for_key = true;
                }
            }
            let Some(bucket) = self.owners.get(&key) else {
                continue;
            };
            if !bucket.contains_key(&owner) {
                continue;
            }
            if self.aliases.contains_key(&key) {
                // Already recorded (ambiguously or by a twin claim):
                // the queued claim adds no information.
                if more_for_key {
                    self.remove_all_unrecorded_for_key(&key);
                }
                continue;
            }
            let contested = bucket.len() > 1;
            if more_for_key {
                self.remove_all_unrecorded_for_key(&key);
            }
            if contested {
                self.aliases.insert(key, None);
            } else {
                self.aliases.insert(key, Some(owner));
            }
        }
    }

    fn remember(&mut self, key: SessionKey, owner: Option<SessionKey>) {
        if self.saturated() {
            // #16564: a `None` mark names no owner, so there is no claim
            // to backfill later; only owner claims are queued.
            if let Some(owner) = &owner {
                self.enqueue_unrecorded(&key, owner);
            }
            return;
        }
        if let Some(existing) = self.aliases.get(&key) {
            if existing != &owner {
                self.aliases.insert(key, None);
            }
            return;
        }
        // #16564/#19305: while queued claims still wait for capacity, a NEW
        // alias must not steal their slot — queue this claim behind them
        // instead. The one exception is a queued claim for this very alias (a
        // `track_owner`-only claim), checked in O(1) via `unrecorded_by_key`.
        // Updates to an already-recorded alias above are unaffected.
        if self.unrecorded_live > 0 && !self.unrecorded_by_key.contains_key(&key) {
            if let Some(owner) = owner {
                self.enqueue_unrecorded(&key, &owner);
            }
            return;
        }
        self.aliases.insert(key, owner);
    }

    pub(in crate::afxdp) fn mark(&mut self, key: SessionKey) {
        self.remember(key, None);
    }

    pub(in crate::afxdp) fn observe(&mut self, key: SessionKey, owner: SessionKey) {
        self.owners
            .entry(key.clone())
            .or_default()
            .entry(owner.clone())
            .or_insert(0);
        self.remember(key.clone(), Some(owner.clone()));
        if self.aliases.contains_key(&key) {
            self.dequeue_unrecorded(&key, &owner);
        }
    }

    /// #15104: record that `owner` claimed `key` without changing the
    /// unique/ambiguous verdict. Used for aliases (such as the canonical
    /// reverse alias) whose ambiguity is driven by displacement marks
    /// rather than by the observe that seeds the wire alias.
    pub(in crate::afxdp) fn track_owner(&mut self, key: SessionKey, owner: SessionKey) {
        self.owners
            .entry(key.clone())
            .or_default()
            .entry(owner.clone())
            .or_insert(0);
        // #16564: a tracked claim published while saturated must also be
        // recoverable, or the canonical alias of a saturated-era session
        // stays unrecorded just like its wire alias.
        if self.saturated() && !self.aliases.contains_key(&key) {
            self.enqueue_unrecorded(&key, &owner);
        }
    }

    /// #15104: drop `owner`'s claim on `key`. When no owner remains, the
    /// alias record is forgotten entirely, so the live population (and
    /// therefore saturation) shrinks. When exactly one owner remains and
    /// its only record is an ambiguity mark left by a displaced publish,
    /// the record is restored to that owner so the shared lookup can
    /// resolve again.
    pub(in crate::afxdp) fn forget_owner(&mut self, key: &SessionKey, owner: &SessionKey) {
        // #16564: this claim can no longer be backfilled, recorded or not.
        self.dequeue_unrecorded(key, owner);
        let mut bucket_empty = false;
        let mut sole_owner: Option<SessionKey> = None;
        if let Some(bucket) = self.owners.get_mut(key) {
            bucket.remove(owner);
            bucket_empty = bucket.is_empty();
            if bucket.len() == 1 {
                sole_owner = bucket.keys().next().cloned();
            }
        }
        if bucket_empty {
            self.owners.remove(key);
            self.aliases.remove(key);
        } else if let Some(sole) = sole_owner
            && matches!(self.aliases.get(key), Some(None))
        {
            self.aliases.insert(key.clone(), Some(sole));
        }
        // #16564: the removal above may have freed alias capacity; give
        // queued claims first use of it. A still-live sole owner whose
        // alias was never recorded is restored here too.
        if !bucket_empty
            && !self.aliases.contains_key(key)
            && let Some(bucket) = self.owners.get(key)
            && bucket.len() == 1
            && let Some(sole) = bucket.keys().next().cloned()
        {
            self.enqueue_unrecorded(key, &sole);
        }
        self.backfill_unrecorded();
    }

    pub(in crate::afxdp) fn contains(&self, key: &SessionKey) -> bool {
        self.saturated() || matches!(self.aliases.get(key), Some(None))
    }

    pub(in crate::afxdp) fn is_unique_for(&self, key: &SessionKey, owner: &SessionKey) -> bool {
        !self.saturated()
            && matches!(self.aliases.get(key), Some(Some(candidate)) if candidate == owner)
    }

    /// #14383: unconditionally record `owner` as the sole owner of `key`,
    /// overwriting any prior ambiguity mark. Used when a removal leaves a
    /// single surviving owner whose entry is re-published into the alias
    /// map. `observe`/`mark` cannot do this: `remember` keeps a `None`
    /// (ambiguous) record sticky forever.
    pub(in crate::afxdp) fn reset_to_owner(&mut self, key: SessionKey, owner: SessionKey) {
        // #16564/#19305: `reset_to_owner` replaces `owners[key]` with the sole
        // surviving `owner`, so any prior queued claims for `key` are obsolete.
        self.remove_all_unrecorded_for_key(&key);
        if self.saturated() && !self.aliases.contains_key(&key) {
            // #16564: do not drop survivor ownership on the floor (the
            // #14383 scan would have discarded it the same way): queue it
            // so the next freed slot restores the survivor.
            self.owners
                .insert(key.clone(), FastMap::from_iter([(owner.clone(), 0u32)]));
            self.enqueue_unrecorded(&key, &owner);
            return;
        }
        self.owners
            .insert(key.clone(), FastMap::from_iter([(owner.clone(), 0u32)]));
        match self.aliases.get(&key) {
            Some(existing) if existing.as_ref() == Some(&owner) => {}
            Some(_) => {
                self.aliases.insert(key, Some(owner));
            }
            None if self.aliases.len() == Self::MAX_KEYS => {
                // Saturated between the guard above and here cannot
                // happen (single lock hold, no re-entry); queue instead
                // of growing past the bound if it ever did.
                self.enqueue_unrecorded(&key, &owner);
            }
            None => {
                self.aliases.insert(key, Some(owner));
            }
        }
        // #20094: if capacity remains below saturation while queued claims wait,
        // backfill immediately so new wire claims are never stranded behind them.
        self.backfill_unrecorded();
    }

    /// #14383 / #20094: drop the record for `key` entirely. Used when a removal
    /// leaves no surviving owner for the alias. Backfills queued live claims in
    /// O(1) per freed slot so wire-alias retirements never leave an unsaturated
    /// index stranded behind unserviced queued claims.
    pub(in crate::afxdp) fn forget(&mut self, key: &SessionKey) {
        self.aliases.remove(key);
        self.owners.remove(key);
        // #16564/#19305: queued claims for a forgotten alias are dead;
        // unlink directly via `unrecorded_by_key` without scanning the FIFO.
        self.remove_all_unrecorded_for_key(key);
        self.backfill_unrecorded();
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn is_queued_unrecorded(&self, key: &SessionKey) -> bool {
        self.unrecorded_by_key.contains_key(key)
    }

    pub(in crate::afxdp) fn unique_owner(&self, key: &SessionKey) -> Option<&SessionKey> {
        if self.saturated() {
            return None;
        }
        self.aliases.get(key).and_then(Option::as_ref)
    }

    pub(in crate::afxdp) fn clear(&mut self) {
        self.aliases.clear();
        self.wire_owners.clear();
        self.owners.clear();
        self.unrecorded_nodes.clear();
        self.unrecorded_free.clear();
        self.unrecorded_head = None;
        self.unrecorded_tail = None;
        self.unrecorded_by_key.clear();
        self.unrecorded_live = 0;
    }

    // ---- #15106: per-wire-key live-owner multiset -------------------------
    //
    // Roster ops run under the SAME index mutex as `aliases`, so the
    // ambiguity record and the roster cannot drift apart at publish/remove.

    /// Record `owner` as claiming `wire_key`. Idempotent per owner: a
    /// same-session re-publish must not inflate the count. New wire keys
    /// above the ingest cap are not recorded (fail-closed saturation),
    /// matching the `remember` alias policy.
    pub(in crate::afxdp) fn observe_wire_owner(&mut self, wire_key: SessionKey, owner: SessionKey) {
        // #16561: do NOT consult the alias saturation here. The alias
        // index fails closed at 16,384 live keys, but the wire roster is
        // decoupled from that cap and must keep recording every owner
        // above it. The only refusal is a NEW wire key while the LIVE
        // roster population is at the roster ceiling: fail closed for
        // that key, recover automatically when removals drop the
        // population (`wire_saturated` is live).
        match self.wire_owners.get_mut(&wire_key) {
            Some(roster) => {
                if !roster.contains(&owner) {
                    roster.push(owner);
                }
            }
            None => {
                if self.wire_owners.len() >= self.wire_key_cap() {
                    return;
                }
                let mut roster = WireOwnerRoster::new();
                roster.push(owner);
                self.wire_owners.insert(wire_key, roster);
            }
        }
    }

    /// Remove `owner` from `wire_key`'s roster. Returns the remaining roster
    /// count, or 0 with `still_recorded` false when nothing was recorded
    /// (saturation or a wire key with no roster entry) so the caller keeps a
    /// fail-closed fallback instead of trusting an empty/missing roster.
    pub(in crate::afxdp) fn remove_wire_owner(
        &mut self,
        wire_key: &SessionKey,
        owner: &SessionKey,
    ) -> u32 {
        let Some(roster) = self.wire_owners.get_mut(wire_key) else {
            return 0;
        };
        if let Some(pos) = roster.iter().position(|candidate| candidate == owner) {
            roster.remove(pos);
        }
        let remaining = roster.len() as u32;
        if roster.is_empty() {
            self.wire_owners.remove(wire_key);
        }
        remaining
    }

    /// Whether a wire survivor answer from `wire_owners` can be trusted.
    /// #16561: a function of the LIVE populations only — false while the
    /// alias index is saturated or while the live roster population is
    /// at its own ceiling. Both clear on removal; neither latches.
    pub(in crate::afxdp) fn wire_owners_trusted(&self) -> bool {
        !self.wire_saturated() && !self.saturated()
    }

    /// #16561: trust predicate for the removal path in
    /// `remove_shared_session_if`. The roster is exact for a wire key
    /// when it recorded the removed owner and the live roster
    /// population is below its ceiling — regardless of the alias
    /// index's 16,384 saturation.
    pub(in crate::afxdp) fn wire_roster_trusted_for_removal(&self) -> bool {
        !self.wire_saturated()
    }

    /// The first (published-first) live owner recorded for `wire_key`, used
    /// only when the caller already knows the roster holds exactly one owner.
    pub(in crate::afxdp) fn wire_first_owner(&self, wire_key: &SessionKey) -> Option<SessionKey> {
        self.wire_owners
            .get(wire_key)
            .and_then(|roster| roster.first().cloned())
    }

    /// #15106: seed/reset `wire_key`'s roster from a survivors snapshot
    /// (legacy reseed when the roster lacks the removed owner) and return the
    /// remaining owner count. Mirrors the pre-#15106 scan's verdict: 0 = drop
    /// the alias and forget, 1 = restore that sole owner, 2+ = stay ambiguous.
    pub(in crate::afxdp) fn reset_wire_owners(
        &mut self,
        wire_key: SessionKey,
        owners: &[SessionKey],
    ) -> u32 {
        self.wire_owners.remove(&wire_key);
        if owners.is_empty() {
            return 0;
        }
        let count = owners.len() as u32;
        let mut roster = WireOwnerRoster::new();
        roster.extend(owners.iter().cloned());
        self.wire_owners.insert(wire_key, roster);
        count
    }

    /// #15106: live owner count recorded for `wire_key` (0 when absent).
    pub(in crate::afxdp) fn wire_owner_count(&self, wire_key: &SessionKey) -> u32 {
        self.wire_owners
            .get(wire_key)
            .map(|roster| roster.len() as u32)
            .unwrap_or(0)
    }

    /// #15106: total live wire-owner roster entries (test/diagnostic gauge).
    #[cfg(test)]
    pub(in crate::afxdp) fn wire_owner_entry_count(&self) -> usize {
        self.wire_owners.values().map(|roster| roster.len()).sum()
    }
}

enum SharedBareTupleScopes {
    One(SessionScope),
    Many(HashSet<SessionScope, HotPathSeededState>),
}

impl SharedBareTupleScopes {
    fn insert(&mut self, scope: SessionScope, state: &HotPathSeededState) {
        let replacement = match self {
            Self::One(existing) if *existing == scope => return,
            Self::One(existing) => {
                let mut scopes = HashSet::with_hasher(*state);
                scopes.insert(*existing);
                scopes.insert(scope);
                Some(Self::Many(scopes))
            }
            Self::Many(scopes) => {
                scopes.insert(scope);
                None
            }
        };
        if let Some(replacement) = replacement {
            *self = replacement;
        }
    }

    /// Remove a scope. Returns true when its tuple bucket becomes empty.
    fn remove(&mut self, scope: SessionScope) -> bool {
        let (empty, collapse_to) = match self {
            Self::One(existing) => return *existing == scope,
            Self::Many(scopes) => {
                if !scopes.remove(&scope) {
                    return false;
                }
                (
                    scopes.is_empty(),
                    (scopes.len() == 1).then(|| *scopes.iter().next().expect("one scope remains")),
                )
            }
        };
        if let Some(only) = collapse_to {
            *self = Self::One(only);
        }
        empty
    }

    fn has_other_scope(&self, scope: SessionScope) -> bool {
        match self {
            Self::One(existing) => *existing != scope,
            Self::Many(scopes) => {
                !scopes.is_empty() && (scopes.len() > 1 || !scopes.contains(&scope))
            }
        }
    }

    fn for_each_scope_excluding(
        &self,
        excluded: Option<SessionScope>,
        mut f: impl FnMut(SessionScope) -> bool,
    ) {
        match self {
            Self::One(existing) => {
                if excluded != Some(*existing) {
                    let _ = f(*existing);
                }
            }
            Self::Many(scopes) => {
                for &scope in scopes {
                    if excluded != Some(scope) && !f(scope) {
                        break;
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Many(scopes) => scopes.len(),
        }
    }

    #[cfg(test)]
    fn contains(&self, scope: SessionScope) -> bool {
        match self {
            Self::One(existing) => *existing == scope,
            Self::Many(scopes) => scopes.contains(&scope),
        }
    }
}

pub(in crate::afxdp) struct SharedSessionBareTupleIndex {
    scopes: HashMap<BareSessionTuple, SharedBareTupleScopes, HotPathSeededState>,
    state: HotPathSeededState,
}

impl Default for SharedSessionBareTupleIndex {
    fn default() -> Self {
        Self::with_seed(crate::hot_hash_seed::hot_path_hash_seed())
    }
}

impl SharedSessionBareTupleIndex {
    fn with_seed(seed: u64) -> Self {
        let state = HotPathSeededState::new(seed);
        Self {
            scopes: HashMap::with_hasher(state),
            state,
        }
    }
}

impl SharedSessionBareTupleIndex {
    pub(in crate::afxdp) fn insert(&mut self, key: &SessionKey) {
        let bare_tuple = key.bare_tuple();
        let scope = key.scope();
        self.scopes
            .entry(bare_tuple)
            .and_modify(|scopes| scopes.insert(scope, &self.state))
            .or_insert(SharedBareTupleScopes::One(scope));
    }

    pub(in crate::afxdp) fn remove(&mut self, key: &SessionKey) {
        let bare_tuple = key.bare_tuple();
        let scope = key.scope();
        let remove_tuple = self
            .scopes
            .get_mut(&bare_tuple)
            .is_some_and(|scopes| scopes.remove(scope));
        if remove_tuple {
            self.scopes.remove(&bare_tuple);
        }
    }

    pub(in crate::afxdp) fn has_other_scope(&self, key: &SessionKey) -> bool {
        self.scopes
            .get(&key.bare_tuple())
            .is_some_and(|scopes| scopes.has_other_scope(key.scope()))
    }

    /// #19217: iterate every live shared-session key sharing `target`'s bare
    /// 5-tuple (optionally excluding `exclude`) in O(1) for the no-collision
    /// and singleton-survivor cases, stopping as soon as `f` returns `false`.
    pub(in crate::afxdp) fn for_each_key_for_bare_tuple_excluding(
        &self,
        target: &SessionKey,
        exclude: Option<&SessionKey>,
        mut f: impl FnMut(SessionKey) -> bool,
    ) {
        let bare = target.bare_tuple();
        let Some(scopes) = self.scopes.get(&bare) else {
            return;
        };
        let excluded_scope = exclude
            .filter(|excluded| excluded.bare_tuple() == bare)
            .map(SessionKey::scope);
        scopes.for_each_scope_excluding(excluded_scope, |scope| f(bare.with_scope(scope)));
    }

    pub(in crate::afxdp) fn clear(&mut self) {
        self.scopes.clear();
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn tuple_count(&self) -> usize {
        self.scopes.len()
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn total_scope_count(&self) -> usize {
        self.scopes.values().map(SharedBareTupleScopes::len).sum()
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn contains_key(&self, key: &SessionKey) -> bool {
        self.scopes
            .get(&key.bare_tuple())
            .is_some_and(|scopes| scopes.contains(key.scope()))
    }
}

/// Primary owners that claim a shared node-served alias. Alias keys retain
/// the owner's routing domain, including the scoped form of canonical aliases,
/// so activity from another domain cannot vouch for this domain's row.
/// SmallVec keeps singleton retrieval O(1) even after a collision bucket grows
/// and later shrinks while retaining its allocation.
#[derive(Default)]
pub(in crate::afxdp) struct SharedServedAliasIndex {
    owners: FastMap<SessionKey, smallvec::SmallVec<[SessionKey; 1]>>,
}

/// #19045: exact `session_id -> shared keys` index over `shared_sessions`
/// (entries with `session_id != 0` only). Maintained under `shared_sessions`
/// on every publish, replacement, removal, and wholesale clear (lock order:
/// `shared_sessions` -> `session_id_keys`, leaf lock matching
/// `bare_tuple_sessions` and `served_aliases`).
///
/// `replica_fence_marks` (#16223) queries this index under one `shared_sessions`
/// lock hold to find the exact candidate rows sharing a replica's non-zero
/// `session_id`, then re-checks the unchanged predicate (Established wire +
/// bare tuple match on stored key or derived reverse key). That turns the
/// global lock hold from O(N shared rows) into O(candidates), with inline
/// capacity 2 covering the common forward+reverse pair with zero heap
/// allocation per session_id.
#[derive(Default)]
pub(in crate::afxdp) struct SharedSessionIdIndex {
    keys_by_id: FastMap<u64, smallvec::SmallVec<[SessionKey; 2]>>,
}

impl SharedSessionIdIndex {
    pub(in crate::afxdp) fn insert(&mut self, session_id: u64, key: &SessionKey) {
        if session_id == 0 {
            return;
        }
        let keys = self.keys_by_id.entry(session_id).or_default();
        if !keys.contains(key) {
            keys.push(key.clone());
        }
    }

    pub(in crate::afxdp) fn remove(&mut self, session_id: u64, key: &SessionKey) {
        if session_id == 0 {
            return;
        }
        let mut empty = false;
        if let Some(keys) = self.keys_by_id.get_mut(&session_id) {
            if let Some(index) = keys.iter().position(|candidate| candidate == key) {
                keys.swap_remove(index);
            }
            empty = keys.is_empty();
        }
        if empty {
            self.keys_by_id.remove(&session_id);
        }
    }

    pub(in crate::afxdp) fn keys(&self, session_id: u64) -> Option<&[SessionKey]> {
        self.keys_by_id.get(&session_id).map(|keys| keys.as_slice())
    }

    pub(in crate::afxdp) fn clear(&mut self) {
        self.keys_by_id.clear();
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn id_count(&self) -> usize {
        self.keys_by_id.len()
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn total_key_count(&self) -> usize {
        self.keys_by_id.values().map(|keys| keys.len()).sum()
    }
}

impl SharedServedAliasIndex {
    pub(in crate::afxdp) fn insert(&mut self, alias: &SessionKey, owner: &SessionKey) {
        let owners = self.owners.entry(alias.clone()).or_default();
        if !owners.contains(owner) {
            owners.push(owner.clone());
        }
    }

    pub(in crate::afxdp) fn remove(&mut self, alias: &SessionKey, owner: &SessionKey) {
        let mut empty = false;
        if let Some(owners) = self.owners.get_mut(alias) {
            if let Some(index) = owners.iter().position(|candidate| candidate == owner) {
                owners.swap_remove(index);
            }
            empty = owners.is_empty();
        }
        if empty {
            self.owners.remove(alias);
        }
    }

    /// Returns the sole owner without walking retained capacity. One lookup
    /// unit covers this map probe and the O(1) SmallVec length/first access.
    pub(in crate::afxdp) fn unique_owner(&self, alias: &SessionKey) -> Option<&SessionKey> {
        let owners = self.owners.get(alias)?;
        (owners.len() == 1).then(|| &owners[0])
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn owner_capacity(&self, alias: &SessionKey) -> usize {
        self.owners.get(alias).map_or(0, |owners| owners.capacity())
    }

    pub(in crate::afxdp) fn clear(&mut self) {
        self.owners.clear();
    }
}

/// Maps a row's stable `entry.key` to every map slot that currently stores
/// that row. Forward-wire aliases intentionally retain their canonical
/// `entry.key`, so looking up only the derived wire tuple misses stale and
/// caller-NAT aliases. Removed slots become tombstones rather than shifting
/// later cursors between lock chunks. Two inline slots cover the published
/// alias and established-restamp alias without a per-alias heap allocation.
pub(in crate::afxdp) struct SharedEntryKeySlot {
    pub(in crate::afxdp) map_key: SessionKey,
    pub(in crate::afxdp) live: bool,
}
pub(in crate::afxdp) type SharedEntryKeyIndex =
    FastMap<SessionKey, smallvec::SmallVec<[SharedEntryKeySlot; 2]>>;

/// #19030: tracks keys in `shared_sessions` whose shared row is locally owned
/// (`SessionOrigin::is_reearnable_local_authority`) and for which NO live
/// local worker currently holds local authority (e.g., after `stop_inner(false)`
/// / bring-up replay demotes every preserved row to `WorkerLocalImport`).
///
/// Lock order: ALWAYS a leaf lock — when paired with `shared_sessions`,
/// `shared_sessions` is acquired first and `keys` second (matching
/// `served_aliases` and `bare_tuple_sessions`). Every mutator holds
/// `shared_sessions`.
///
/// Fast-path guard: `count` mirrors `keys.len()` (written under `keys` mutex
/// with `Ordering::Release`, read lock-free with `Ordering::Acquire`). In
/// steady state (`count == 0`), both `contains_fast` on `WorkerLocalImport`
/// hits and `remove_under_shared_lock` on `publish_shared_session` /
/// `remove_shared_session_if` execute a single atomic load and take ZERO locks.
#[derive(Default)]
pub(in crate::afxdp) struct UnownedLocalAuthorityIndex {
    count: std::sync::atomic::AtomicUsize,
    keys: Mutex<FastSet<SessionKey>>,
}

impl UnownedLocalAuthorityIndex {
    #[inline]
    pub(in crate::afxdp) fn has_any(&self) -> bool {
        self.count.load(std::sync::atomic::Ordering::Acquire) != 0
    }

    #[inline]
    pub(in crate::afxdp) fn contains_fast(&self, key: &SessionKey) -> bool {
        if self.count.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return false;
        }
        crate::afxdp::shared_ops::lock_shared_recover(&self.keys).contains(key)
    }

    #[inline]
    pub(in crate::afxdp) fn contains_under_shared_lock(&self, key: &SessionKey) -> bool {
        if self.count.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            return false;
        }
        crate::afxdp::shared_ops::lock_shared_recover(&self.keys).contains(key)
    }

    pub(in crate::afxdp) fn mark_all_local_under_shared_lock(
        &self,
        shared: &FastMap<SessionKey, SyncedSessionEntry>,
    ) {
        let mut keys = crate::afxdp::shared_ops::lock_shared_recover(&self.keys);
        keys.clear();
        for (key, entry) in shared {
            if entry.origin.is_reearnable_local_authority() {
                keys.insert(key.clone());
            }
        }
        self.count
            .store(keys.len(), std::sync::atomic::Ordering::Release);
    }

    /// #18792: clear and mark all re-earnable local-authority rows across all
    /// 64 shards of `ShardedSharedSessions`, locking at most one shard at a
    /// time in canonical `shared_sessions[s] -> unowned_local_authority` order.
    pub(in crate::afxdp) fn mark_all_local_across_shards(
        &self,
        synced: &crate::afxdp::shared_ops::ShardedSharedSessions,
    ) {
        {
            let mut keys = crate::afxdp::shared_ops::lock_shared_recover(&self.keys);
            keys.clear();
            self.count.store(0, std::sync::atomic::Ordering::Release);
        }
        synced.for_each_shard(|_, shard| {
            let mut keys = crate::afxdp::shared_ops::lock_shared_recover(&self.keys);
            for (key, entry) in shard {
                if entry.origin.is_reearnable_local_authority() {
                    keys.insert(key.clone());
                }
            }
            self.count
                .store(keys.len(), std::sync::atomic::Ordering::Release);
        });
    }

    pub(in crate::afxdp) fn mark_key_under_shared_lock(&self, key: &SessionKey) {
        let mut keys = crate::afxdp::shared_ops::lock_shared_recover(&self.keys);
        if keys.insert(key.clone()) {
            self.count
                .store(keys.len(), std::sync::atomic::Ordering::Release);
        }
    }

    #[inline]
    pub(in crate::afxdp) fn remove_under_shared_lock(&self, key: &SessionKey) {
        if self.count.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            return;
        }
        let mut keys = crate::afxdp::shared_ops::lock_shared_recover(&self.keys);
        if keys.remove(key) {
            self.count
                .store(keys.len(), std::sync::atomic::Ordering::Release);
        }
    }

    pub(in crate::afxdp) fn clear_under_shared_lock(&self) {
        if self.count.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            return;
        }
        let mut keys = crate::afxdp::shared_ops::lock_shared_recover(&self.keys);
        keys.clear();
        self.count.store(0, std::sync::atomic::Ordering::Release);
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn len(&self) -> usize {
        self.count.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// #18792: 16-way sharded node-wide count of live forward NAT sessions by
/// normalized L3 reverse key (`protocol = 0` bucket -> per-real-protocol count).
///
/// Maintained in `publish_shared_session_inner` and `remove_shared_session_if`
/// (and cleared in `SharedSessionOwnerRgIndexes::clear`) so a worker that has
/// NOT eagerly materialized a peer-synced NAT session can still fail-closed on
/// split-RSS non-first reply fragments in
/// `session_gated_reverse_fragment_requires_nat_translation` without locking
/// or scanning `shared_sessions`. Fast path is a single `AtomicUsize` load
/// (`total == 0` -> zero locks).
pub(in crate::afxdp) struct SharedL3ReverseCounts {
    shards: crate::sharded::ShardedMap<
        crate::session::L3ReverseKey,
        Mutex<FastMap<crate::session::L3ReverseKey, FastMap<u8, u32>>>,
        16,
    >,
    total: crate::sharded::PaddedShard<std::sync::atomic::AtomicUsize>,
}

impl Default for SharedL3ReverseCounts {
    fn default() -> Self {
        Self {
            shards: crate::sharded::ShardedMap::new(),
            total: crate::sharded::PaddedShard::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}

impl SharedL3ReverseCounts {
    pub(in crate::afxdp) fn insert(&self, key: crate::session::L3ReverseKey) {
        let index_key = crate::session::l3_reverse_fragment_index_key(key);
        let mut shard = crate::afxdp::shared_ops::lock_shared_recover(
            self.shards.shard_for(&index_key).get(),
        );
        let count = shard
            .entry(index_key)
            .or_default()
            .entry(key.protocol)
            .or_insert(0);
        *count = count.saturating_add(1);
        self.total
            .get()
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    pub(in crate::afxdp) fn remove(&self, key: crate::session::L3ReverseKey) {
        if self.total.get().load(std::sync::atomic::Ordering::Acquire) == 0 {
            return;
        }
        let index_key = crate::session::l3_reverse_fragment_index_key(key);
        let mut shard = crate::afxdp::shared_ops::lock_shared_recover(
            self.shards.shard_for(&index_key).get(),
        );
        let mut removed = false;
        let mut empty_outer = false;
        if let Some(protos) = shard.get_mut(&index_key) {
            if let Some(count) = protos.get_mut(&key.protocol) {
                removed = true;
                if *count <= 1 {
                    protos.remove(&key.protocol);
                } else {
                    *count -= 1;
                }
            }
            empty_outer = protos.is_empty();
        }
        if empty_outer {
            shard.remove(&index_key);
        }
        if removed {
            self.total
                .get()
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    /// True if any live shared forward NAT session matches `reply_key` (with
    /// native-shim protocol `255` matching any real protocol in the bucket).
    #[inline]
    pub(in crate::afxdp) fn contains_reply(&self, reply_key: &crate::session::L3ReverseKey) -> bool {
        if self.total.get().load(std::sync::atomic::Ordering::Acquire) == 0 {
            return false;
        }
        let index_key = crate::session::l3_reverse_fragment_index_key(*reply_key);
        let shard = crate::afxdp::shared_ops::lock_shared_recover(
            self.shards.shard_for(&index_key).get(),
        );
        let Some(protos) = shard.get(&index_key) else {
            return false;
        };
        if reply_key.protocol == 255 {
            !protos.is_empty()
        } else {
            protos.contains_key(&reply_key.protocol)
        }
    }

    pub(in crate::afxdp) fn clear(&self) {
        for shard in self.shards.shards() {
            crate::afxdp::shared_ops::lock_shared_recover(shard.get()).clear();
        }
        self.total
            .get()
            .store(0, std::sync::atomic::Ordering::Release);
    }
}

/// #19068: per-shard bounded FIFO ring + keyed hash set of recently claimed
/// RT_FLOW `SESSION_CLOSE` `session_id`s. Lazy-allocated (`Default` allocates
/// 0 bytes) so idle/small fixtures pay zero heap overhead.
#[derive(Default)]
struct BoundedSessionIdRing {
    set: FastSet<u64>,
    ring: VecDeque<u64>,
}

impl BoundedSessionIdRing {
    fn try_claim(&mut self, session_id: u64, cap: usize) -> bool {
        debug_assert!(cap > 0);
        if !self.set.insert(session_id) {
            return false;
        }
        if self.ring.len() >= cap
            && let Some(evicted) = self.ring.pop_front()
        {
            self.set.remove(&evicted);
        }
        self.ring.push_back(session_id);
        true
    }
}

/// #19068: 64-way cache-line-isolated (`#[repr(align(128))]` via
/// [`crate::sharded::ShardedMap`]) bounded close-claim gate making
/// `RT_FLOW SESSION_CLOSE` emission strictly at-most-once per non-zero
/// `session_id` across concurrent worker expiry flushes, `ClearSessions` /
/// `delete_policy_batch`, and `SharedSessionSweeper`.
///
/// Strictly RT_FLOW-only: never gates HA delete authority, shared teardown,
/// sibling delete fan-out, or RPC fallback mirroring. Zero per-packet hot-path
/// touches — consulted only at the final `emit_session_close_rt_flow` call
/// sites after all permit/requeue/standby guards have passed.
pub(crate) struct RtFlowCloseClaims {
    shards: crate::sharded::ShardedMap<u64, Mutex<BoundedSessionIdRing>, { Self::SHARDS }>,
}

impl Default for RtFlowCloseClaims {
    fn default() -> Self {
        Self {
            shards: crate::sharded::ShardedMap::new(),
        }
    }
}

impl RtFlowCloseClaims {
    pub(crate) const SHARDS: usize = 64;
    pub(crate) const SHARD_CAP: usize = 1024;

    /// Claim the sole RT_FLOW `SESSION_CLOSE` emission right for `session_id`.
    ///
    /// - `session_id == 0` (legacy zero-id fallback) always returns `true`
    ///   without locking or recording, as zero IDs cannot be deduplicated.
    /// - Non-zero `session_id` returns `true` on the first claim and `false`
    ///   on every duplicate claim while `session_id` remains within its
    ///   shard's bounded ring (`SHARD_CAP = 1024`, `65,536` node-wide).
    #[inline]
    pub(crate) fn try_claim(&self, session_id: u64) -> bool {
        if session_id == 0 {
            return true;
        }
        let mut guard = self.shards.shard_for(&session_id).lock();
        guard.try_claim(session_id, Self::SHARD_CAP)
    }
}

#[derive(Clone)]
pub(in crate::afxdp) struct SharedSessionOwnerRgIndexes {
    pub(in crate::afxdp) sessions: Arc<Mutex<OwnerRgSessionIndex>>,
    pub(in crate::afxdp) nat_sessions: Arc<Mutex<OwnerRgSessionIndex>>,
    pub(in crate::afxdp) forward_wire_sessions: Arc<Mutex<OwnerRgSessionIndex>>,
    pub(in crate::afxdp) reverse_prewarm_sessions: Arc<Mutex<OwnerRgSessionIndex>>,
    pub(in crate::afxdp) nat_ambiguities: Arc<Mutex<SharedNatAmbiguityIndex>>,
    // #14383: forward-wire counterpart of `nat_ambiguities` — records every
    // owner that ever claimed a forward-wire key so the shared wire lookup
    // can fail closed instead of resolving to the last-published session.
    pub(in crate::afxdp) wire_ambiguities: Arc<Mutex<SharedNatAmbiguityIndex>>,
    pub(in crate::afxdp) bare_tuple_sessions: Arc<Mutex<SharedSessionBareTupleIndex>>,
    /// #18663: aliases -> every live primary owner claiming that alias. Kept
    /// under the shared-primary lock during publish/remove so evidence lookup
    /// cannot observe a primary/alias publication gap.
    pub(in crate::afxdp) served_aliases: Arc<Mutex<SharedServedAliasIndex>>,
    /// #19045: `session_id -> shared keys` over `shared_sessions` (non-zero
    /// ids only). Kept under `shared_sessions` on every publish/remove/clear
    /// so `replica_fence_marks` (#16223) is O(candidates) instead of O(N).
    pub(in crate::afxdp) session_id_keys: Arc<Mutex<SharedSessionIdIndex>>,
    /// #18662: exact `entry.key` -> map-slot index for forward-wire aliases
    /// queried by the ct-slice stage/count reader.
    pub(in crate::afxdp) stage_counts_forward_wire_sessions: Arc<Mutex<SharedEntryKeyIndex>>,
    /// #18562: the node's ONE punt-seed directory, handed to every worker's
    /// `SessionTable` in `worker_loop` (`set_punt_seed_directory`). It
    /// mirrors live worker TABLES, not the shared maps, so `clear` below
    /// leaves it alone: each table retires its own rows (remove/refresh/drop).
    pub(in crate::afxdp) punt_seeds: Arc<crate::session::PuntSeedDirectory>,
    /// #19147: the coordinator's steering registry and BPF maps, so that EVERY
    /// removal of a shared entry releases the coordinator's claim on its rows.
    /// The #9560 round 3 contract is "every authoritative removal of the
    /// shared entry releases that claim". It was kept by six call sites and
    /// missed by eight others (#19147's census). Like the #7209 prewarm
    /// un-file, the release now lives in the removal primitive
    /// (`remove_shared_session_if`) and in `clear` below, so a removal path
    /// cannot forget it. Attached once by `Coordinator::new`; an index set
    /// built alone (unit fixtures) has none and releases nothing.
    pub(in crate::afxdp) coordinator_steering: Arc<std::sync::OnceLock<CoordinatorSteering>>,
    /// #19030: locally-owned shared rows that currently have no live worker
    /// holding authority (marked on worker teardown/replay, cleared on publish,
    /// removal, demotion, or prewarm `SharedPromote` restore).
    pub(in crate::afxdp) unowned_local_authority: Arc<UnownedLocalAuthorityIndex>,
    /// #19046: per-incarnation live packet-admission clocks (`forward_key ->
    /// (session_id, Arc<LiveServedClock>)`), maintained under `shared_sessions`
    /// on publish/remove/clear and read by the `#19063` restore close fence.
    pub(in crate::afxdp) live_served_clocks: Arc<crate::session::LiveServedRegistry>,
    /// #19318: node-wide sharded sibling counter registry bridging sibling
    /// workers' single-writer atomic slots into the authoring worker's Close
    /// delta and RT_FLOW SESSION_CLOSE harvest.
    pub(in crate::afxdp) session_counters: Arc<crate::session::SessionCounterRegistry>,
    /// #18792: sharded L3 reverse-NAT presence counts for split-RSS non-first
    /// reply fragments when a worker has not lazily materialized the session.
    pub(in crate::afxdp) l3_reverse_counts: Arc<SharedL3ReverseCounts>,
    /// #19068: 64-way sharded bounded claim set making `RT_FLOW SESSION_CLOSE`
    /// emission exactly-once per non-zero `session_id` across worker expiry
    /// flushes, `ClearSessions`/`delete_policy_batch`, and `SharedSessionSweeper`.
    /// Strictly RT_FLOW-only (never alters HA delete authority). Intentionally
    /// retained across `SharedSessionOwnerRgIndexes::clear()` so a worker's
    /// queued Close racing `clear_mirror` cannot double-emit.
    pub(in crate::afxdp) rt_flow_close_claims: Arc<RtFlowCloseClaims>,
    /// #20305: durable lock-free resync obligation latched whenever
    /// `SharedSessionSweeper` removes an aged row whose HA Close delta could
    /// not be queued losslessly on the event stream.
    pub(in crate::afxdp) sweeper_resync: Arc<crate::afxdp::ha::SweeperResyncLatch>,
}

/// #19147: what the shared store needs to release coordinator steering claims.
pub(in crate::afxdp) struct CoordinatorSteering {
    pub(in crate::afxdp) owners: Arc<crate::afxdp::bpf_map::SteeringRowOwners>,
    pub(in crate::afxdp) maps: Arc<arc_swap::ArcSwap<crate::afxdp::coordinator::BpfMaps>>,
}

impl SharedSessionOwnerRgIndexes {
    /// #19147: attach the coordinator's steering registry and maps. Called
    /// once, by `Coordinator::new`; a second call is ignored (the registry is
    /// one per coordinator and never replaced).
    pub(in crate::afxdp) fn attach_coordinator_steering(
        &self,
        owners: Arc<crate::afxdp::bpf_map::SteeringRowOwners>,
        maps: Arc<arc_swap::ArcSwap<crate::afxdp::coordinator::BpfMaps>>,
    ) {
        let _ = self
            .coordinator_steering
            .set(CoordinatorSteering { owners, maps });
    }

    /// #19147: release the rows the coordinator holds for `owner`, whose
    /// shared entry was just removed: the registry BOOKKEEPING only (phase 1).
    /// The caller is the removal primitive, still holding the shared-session
    /// lock, so a concurrent publisher of a replacement under the same key
    /// cannot have claimed yet (it publishes under that lock and claims
    /// after), and this release cannot drop its claim. The BPF operations it
    /// decided on are returned, for `commit_coordinator_release` after the lock
    /// (#19147 review, seat r23 P3-2). Lock order: shared sessions, then the
    /// registry's holdings and row shards; no registry path takes a
    /// shared-session lock.
    pub(in crate::afxdp) fn release_coordinator_claims_deferred(
        &self,
        owner: &SessionKey,
    ) -> Option<crate::afxdp::bpf_map::DeferredSteeringOps> {
        let steering = self.coordinator_steering.get()?;
        Some(crate::afxdp::bpf_map::release_coordinator_held_rows_deferred(
            &steering.owners,
            owner,
        ))
    }

    /// #19147 (review, seat r23 P3-2): perform the BPF operations
    /// `release_coordinator_claims_deferred` decided on. The caller runs this
    /// AFTER releasing the shared-session lock; each op is re-checked under
    /// its row-shard lock.
    pub(in crate::afxdp) fn commit_coordinator_release(
        &self,
        ops: crate::afxdp::bpf_map::DeferredSteeringOps,
    ) {
        let Some(steering) = self.coordinator_steering.get() else {
            return;
        };
        let maps = steering.maps.load();
        let fd = maps.session_map_fd.as_ref().map_or(-1, |fd| fd.fd);
        crate::afxdp::bpf_map::commit_deferred_steering_ops(
            crate::afxdp::bpf_map::SteeringMap {
                fd,
                owners: &steering.owners,
                holder: crate::afxdp::bpf_map::SteeringHolder::Coordinator,
            },
            ops,
        );
    }
}

impl Default for SharedSessionOwnerRgIndexes {
    fn default() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(FastMap::default())),
            nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            reverse_prewarm_sessions: Arc::new(Mutex::new(FastMap::default())),
            nat_ambiguities: Arc::new(Mutex::new(SharedNatAmbiguityIndex::default())),
            wire_ambiguities: Arc::new(Mutex::new(SharedNatAmbiguityIndex::default())),
            bare_tuple_sessions: Arc::new(Mutex::new(SharedSessionBareTupleIndex::default())),
            served_aliases: Arc::new(Mutex::new(SharedServedAliasIndex::default())),
            session_id_keys: Arc::new(Mutex::new(SharedSessionIdIndex::default())),
            stage_counts_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            punt_seeds: Arc::new(crate::session::PuntSeedDirectory::new()),
            coordinator_steering: Arc::new(std::sync::OnceLock::new()),
            unowned_local_authority: Arc::new(UnownedLocalAuthorityIndex::default()),
            live_served_clocks: Arc::new(crate::session::LiveServedRegistry::default()),
            session_counters: Arc::new(crate::session::SessionCounterRegistry::default()),
            l3_reverse_counts: Arc::new(SharedL3ReverseCounts::default()),
            rt_flow_close_claims: Arc::new(RtFlowCloseClaims::default()),
            sweeper_resync: Arc::new(crate::afxdp::ha::SweeperResyncLatch::default()),
        }
    }
}

impl SharedSessionOwnerRgIndexes {
    /// #6653: RECOVERING locks, for the same reason as the session maps this
    /// mirrors. `if let Ok(..)` skipped a poisoned index, so a teardown could
    /// empty the maps and leave an index populated (or the reverse) — the
    /// indexes exist to mirror the maps, and a poisoned one that survives
    /// teardown is precisely the divergence they cannot represent.
    pub(in crate::afxdp) fn clear(
        &self,
        shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
        shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    ) {
        // Keep the primary map (all 64 shards in ascending order) and
        // secondary indexes paired under the same lock order used by publish,
        // removal, and close validation.
        shared_sessions.clear_all_locked_with(|| {
            let mut bare_tuple_sessions =
                crate::afxdp::shared_ops::lock_shared_recover(&self.bare_tuple_sessions);
            let mut served_aliases =
                crate::afxdp::shared_ops::lock_shared_recover(&self.served_aliases);
            bare_tuple_sessions.clear();
            drop(bare_tuple_sessions);
            served_aliases.clear();
            drop(served_aliases);
            crate::afxdp::shared_ops::lock_shared_recover(&self.session_id_keys).clear();
            self.unowned_local_authority.clear_under_shared_lock();
            self.live_served_clocks.clear();
            self.session_counters.clear();
            self.l3_reverse_counts.clear();
            // #19068: intentionally do NOT clear `rt_flow_close_claims` on
            // `ClearSessions` / index reset: a worker's queued Close and
            // `clear_mirror` can race for the same `session_id`, and new
            // sessions after a clear allocate monotonic fresh `session_id`s.
            // #19147: every coordinator claim stood for a shared entry just
            // cleared. Retire them all (no BPF delete; the rows linger unowned, as
            // `retire_workers` leaves worker rows), still under the shared locks so
            // a publisher waiting on them claims only after this.
            if let Some(steering) = self.coordinator_steering.get() {
                steering.owners.retire_coordinator();
            }
        });
        let mut wire_sessions =
            crate::afxdp::shared_ops::lock_shared_recover(shared_forward_wire_sessions);
        let mut stage_counts_wire =
            crate::afxdp::shared_ops::lock_shared_recover(&self.stage_counts_forward_wire_sessions);
        wire_sessions.clear();
        stage_counts_wire.clear();
        drop(stage_counts_wire);
        drop(wire_sessions);

        crate::afxdp::shared_ops::lock_shared_recover(&self.sessions).clear();
        crate::afxdp::shared_ops::lock_shared_recover(&self.nat_sessions).clear();
        crate::afxdp::shared_ops::lock_shared_recover(&self.forward_wire_sessions).clear();
        crate::afxdp::shared_ops::lock_shared_recover(&self.reverse_prewarm_sessions).clear();
        crate::afxdp::shared_ops::lock_shared_recover(&self.nat_ambiguities).clear();
        crate::afxdp::shared_ops::lock_shared_recover(&self.wire_ambiguities).clear();
    }
}
#[cfg(test)]
mod bare_tuple_keyed_hash_tests_12778 {
    use super::*;
    use std::hash::BuildHasher;
    use std::net::{IpAddr, Ipv6Addr};

    #[test]
    fn shared_bare_tuple_index_uses_keyed_hash_12778() {
        let placement = |seed| {
            let index = SharedSessionBareTupleIndex::with_seed(seed);
            (0..256u16)
                .map(|i| {
                    let key = SessionKey {
                        addr_family: libc::AF_INET6 as u8,
                        protocol: crate::afxdp::PROTO_UDP,
                        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, i, 0, 0, 0, 1)),
                        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 2)),
                        src_port: 40_000,
                        dst_port: 443,
                        discriminator: Default::default(),
                        routing_domain: 0,
                    };
                    index.scopes.hasher().hash_one(&key.bare_tuple()) & 0x3f
                })
                .collect::<Vec<_>>()
        };
        for seed in [1, 42, 0x0123_4567_89ab_cdef, u64::MAX] {
            let buckets: std::collections::HashSet<_> = placement(seed).into_iter().collect();
            assert!(
                buckets.len() > 32,
                "seed {seed:#x} spread to only {} buckets",
                buckets.len()
            );
        }
        assert_ne!(
            placement(42),
            placement(43),
            "seed must change bare tuple layout"
        );
    }

    #[test]
    fn shared_bare_tuple_index_preserves_cross_scope_lookup_12778() {
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::afxdp::PROTO_UDP,
            src_ip: "192.0.2.1".parse().unwrap(),
            dst_ip: "198.51.100.2".parse().unwrap(),
            src_port: 40_000,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 1,
        };
        let other_scope = SessionKey {
            routing_domain: 2,
            ..key
        };
        let mut index = SharedSessionBareTupleIndex::default();
        index.insert(&key);
        assert!(!index.has_other_scope(&key));
        index.insert(&other_scope);
        assert!(index.has_other_scope(&key));
        index.remove(&other_scope);
        assert!(!index.has_other_scope(&key));
    }

    #[test]
    fn shared_bare_tuple_index_enumerates_survivors_excluding_removed_19217() {
        let base = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::afxdp::PROTO_TCP,
            src_ip: "192.0.2.10".parse().unwrap(),
            dst_ip: "198.51.100.20".parse().unwrap(),
            src_port: 41_000,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 1,
        };
        let d2 = SessionKey {
            routing_domain: 2,
            ..base
        };
        let d3 = SessionKey {
            routing_domain: 3,
            discriminator: crate::session::TunnelDiscriminator::Keyed(7),
            ..base
        };
        let mut index = SharedSessionBareTupleIndex::default();
        assert!(index.is_empty());

        let collect = |index: &SharedSessionBareTupleIndex,
                       target: &SessionKey,
                       exclude: Option<&SessionKey>| {
            let mut out = Vec::new();
            index.for_each_key_for_bare_tuple_excluding(target, exclude, |k| {
                out.push(k);
                true
            });
            out
        };

        index.insert(&base);
        assert_eq!(index.tuple_count(), 1);
        assert_eq!(index.total_scope_count(), 1);
        assert!(collect(&index, &base, Some(&base)).is_empty());
        assert_eq!(collect(&index, &d2, None), vec![base.clone()]);

        // Promote One -> Many with 3 scopes.
        index.insert(&d2);
        index.insert(&d3);
        assert_eq!(index.tuple_count(), 1);
        assert_eq!(index.total_scope_count(), 3);
        let survivors = collect(&index, &base, Some(&base));
        assert_eq!(survivors.len(), 2);
        assert!(survivors.contains(&d2));
        assert!(survivors.contains(&d3));

        // Early-stop stops after first matching scope.
        let mut visits = 0usize;
        index.for_each_key_for_bare_tuple_excluding(&base, Some(&base), |_| {
            visits += 1;
            false
        });
        assert_eq!(visits, 1);

        // Remove down to 1 scope (Many -> One) and then 0 scopes.
        index.remove(&base);
        index.remove(&d3);
        assert_eq!(index.tuple_count(), 1);
        assert_eq!(index.total_scope_count(), 1);
        assert_eq!(collect(&index, &base, Some(&base)), vec![d2.clone()]);
        index.remove(&d2);
        assert!(index.is_empty());
        assert_eq!(index.tuple_count(), 0);
        assert_eq!(index.total_scope_count(), 0);
    }
}

#[cfg(test)]
#[path = "session_index_keyed_hash_19405_tests.rs"]
mod keyed_hash_19405_tests;

#[cfg(test)]
#[path = "session_index_o1_backfill_19305_tests.rs"]
mod o1_backfill_19305_tests;

#[cfg(test)]
mod rt_flow_close_claims_19068_tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn rt_flow_close_claims_layout_and_lazy_zero_alloc_19068() {
        assert_eq!(RtFlowCloseClaims::SHARDS, 64);
        assert_eq!(RtFlowCloseClaims::SHARD_CAP, 1024);
        assert_eq!(
            std::mem::align_of::<crate::sharded::PaddedShard<Mutex<BoundedSessionIdRing>>>(),
            128,
            "each RtFlowCloseClaims shard must be 128-byte aligned to prevent false sharing"
        );
        assert_eq!(
            std::mem::align_of::<RtFlowCloseClaims>(),
            128,
            "RtFlowCloseClaims must preserve 128-byte shard alignment"
        );
        let claims = RtFlowCloseClaims::default();
        for shard in claims.shards.shards() {
            let guard = shard.lock();
            assert_eq!(guard.set.capacity(), 0, "fresh shard set must allocate 0 bytes");
            assert_eq!(guard.ring.capacity(), 0, "fresh shard ring must allocate 0 bytes");
        }
    }

    #[test]
    fn rt_flow_close_claims_dedup_and_zero_passthrough_19068() {
        let claims = RtFlowCloseClaims::default();
        // Zero-id legacy fallback always passes through without claiming.
        for _ in 0..8 {
            assert!(
                claims.try_claim(0),
                "session_id == 0 must always pass through without deduplication"
            );
        }
        for shard in claims.shards.shards() {
            let guard = shard.lock();
            assert!(guard.set.is_empty() && guard.ring.is_empty());
        }
        // Non-zero id claims once and rejects every subsequent duplicate.
        assert!(claims.try_claim(0x19068));
        assert!(!claims.try_claim(0x19068));
        assert!(!claims.try_claim(0x19068));
        // Distinct non-zero ids remain independent.
        assert!(claims.try_claim(0x19069));
        assert!(!claims.try_claim(0x19069));
    }

    #[test]
    fn rt_flow_close_claims_bounded_ring_eviction_19068() {
        let claims = RtFlowCloseClaims::default();
        // Collect SHARD_CAP + 1 distinct non-zero ids that all route to shard 0.
        let mut shard0_ids = Vec::with_capacity(RtFlowCloseClaims::SHARD_CAP + 1);
        let mut candidate: u64 = 1;
        while shard0_ids.len() <= RtFlowCloseClaims::SHARD_CAP {
            if claims.shards.shard_index_for(&candidate) == 0 {
                shard0_ids.push(candidate);
            }
            candidate += 1;
        }
        // Fill shard 0 to exact capacity.
        for &id in &shard0_ids[..RtFlowCloseClaims::SHARD_CAP] {
            assert!(claims.try_claim(id), "initial claim for {id} must succeed");
        }
        // While at cap, the oldest id is still retained and deduplicated.
        assert!(
            !claims.try_claim(shard0_ids[0]),
            "oldest id must still be present before eviction"
        );
        {
            let guard = claims.shards.shard_at(0).lock();
            assert_eq!(guard.set.len(), RtFlowCloseClaims::SHARD_CAP);
            assert_eq!(guard.ring.len(), RtFlowCloseClaims::SHARD_CAP);
        }
        // One more claim on shard 0 evicts the oldest id only.
        let overflow_id = shard0_ids[RtFlowCloseClaims::SHARD_CAP];
        assert!(claims.try_claim(overflow_id));
        assert!(!claims.try_claim(overflow_id));
        assert!(
            !claims.try_claim(shard0_ids[1]),
            "second-oldest id must remain retained"
        );
        assert!(
            claims.try_claim(shard0_ids[0]),
            "evicted oldest id must be reclaimable once rotated out of the bounded ring"
        );
        let guard = claims.shards.shard_at(0).lock();
        assert_eq!(guard.set.len(), RtFlowCloseClaims::SHARD_CAP);
        assert_eq!(guard.ring.len(), RtFlowCloseClaims::SHARD_CAP);
    }

    #[test]
    fn rt_flow_close_claims_concurrent_single_winner_19068() {
        const THREADS: usize = 8;
        const IDS: usize = 256;
        let claims = Arc::new(RtFlowCloseClaims::default());
        let barrier = Arc::new(Barrier::new(THREADS));
        let per_id_wins: Arc<Vec<std::sync::atomic::AtomicUsize>> = Arc::new(
            (0..IDS)
                .map(|_| std::sync::atomic::AtomicUsize::new(0))
                .collect(),
        );
        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            let claims = Arc::clone(&claims);
            let barrier = Arc::clone(&barrier);
            let per_id_wins = Arc::clone(&per_id_wins);
            handles.push(std::thread::spawn(move || {
                let mut wins = 0usize;
                barrier.wait();
                for i in 0..IDS {
                    let id = (((i as u64) + 1) << 32) | 0x19068;
                    if claims.try_claim(id) {
                        per_id_wins[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        wins += 1;
                    }
                }
                wins
            }));
        }
        let total_wins: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(
            total_wins, IDS,
            "every session_id must have exactly one winning RT_FLOW close claim across {THREADS} racing threads"
        );
        for (i, wins) in per_id_wins.iter().enumerate() {
            assert_eq!(
                wins.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "session_id index {i} must have exactly 1 winning claim across {THREADS} racing threads"
            );
        }
    }
}
