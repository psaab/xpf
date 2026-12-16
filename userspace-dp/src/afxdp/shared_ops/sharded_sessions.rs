//! #18792: 64-way cache-padded sharded `shared_sessions` primary table.
//!
//! Replaces the single `Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>`
//! with a 64-way `ShardedMap` (`#17269` `#[repr(align(128))]` `PaddedShard`)
//! and an exact `AtomicUsize` length maintained under shard locks for O(1)
//! `len()` / `is_empty()` without touching any shard lock.
//!
//! ## Strict Lock Ordering (`#19145`/`#19147`/`#18658`/`#18792`)
//! - Multi-shard operations MUST acquire shards in strict ascending shard
//!   index order (`min(s1, s2)` then `max(s1, s2)`, deduping `s1 == s2`; or
//!   `0..SHARED_SESSION_SHARDS` for full sweeps).
//! - Shard locks sit at the exact same level the former single
//!   `shared_sessions` mutex occupied: acquired BEFORE secondary indexes
//!   (`bare_tuple_sessions`, `served_aliases`, `session_id_keys`,
//!   `unowned_local_authority`, `coordinator_publication` / steering shards),
//!   and NEVER held across any BPF syscall.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) const SHARED_SESSION_SHARDS: usize = 64;

/// #19978 / #20177: compact shared L7 DPI verdict stored in the 64-way sharded
/// `synced_app_ids` side-table so both HA imports AND local split-RSS sibling
/// workers adopt the forward worker's finalized verdict and CoS overrides
/// without re-judging reply packets alone. `session_id` (0 = HA wildcard)
/// prevents 5-tuple-reuse ABA adoption of a prior incarnation's verdict.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SyncedDpiState {
    pub(crate) session_id: u64,
    pub(crate) app_id: u16,
    pub(crate) finalized: bool,
    pub(crate) cos_queue_id: Option<u8>,
    pub(crate) dscp_rewrite: Option<u8>,
}

const _: () = assert!(std::mem::size_of::<SyncedDpiState>() == 16);

/// #20311: incarnation-scoped shared forwarding-group decision stored in the
/// 64-way sharded `fwd_group_decisions` side-table so an in-place replacement
/// or late stale-worker write can never leak a prior incarnation's pinned
/// member onto a new session on the same 5-tuple (`session_id == 0` is the
/// legacy/HA wildcard).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SyncedFwdGroupDecision {
    pub(crate) session_id: u64,
    pub(crate) decision: u16,
}

const _: () = assert!(std::mem::size_of::<SyncedFwdGroupDecision>() == 16);

/// #18792: 64-way sharded primary shared-session table.
pub(crate) struct ShardedSharedSessions {
    shards: crate::sharded::ShardedMap<
        SessionKey,
        Mutex<FastMap<SessionKey, SyncedSessionEntry>>,
        SHARED_SESSION_SHARDS,
    >,
    /// #19583 / #19978: 64-way sharded L7 DPI finalized verdict side-table
    /// keyed by `SessionKey`. Touched ONLY on HA session-sync import, local
    /// DPI finalization, and cold-path worker lazy materialization — NEVER on
    /// the established finalized packet fast path. Automatically pruned
    /// alongside `shards` on remove/clear (zero cliff-wipe).
    synced_app_ids: crate::sharded::ShardedMap<
        SessionKey,
        Mutex<FastMap<SessionKey, SyncedDpiState>>,
        SHARED_SESSION_SHARDS,
    >,
    /// #19645/#19648/#20311: 64-way sharded incarnation-scoped forwarding-group
    /// `FwdDecision` side-table keyed by forward `SessionKey`. Touched ONLY on
    /// session miss install, late-DPI re-walk, and cold-path sibling
    /// materialization / HA import — NEVER on the established packet fast path.
    /// Automatically pruned on remove/clear and incarnation-changing replacement
    /// alongside `shards`.
    fwd_group_decisions: crate::sharded::ShardedMap<
        SessionKey,
        Mutex<FastMap<SessionKey, SyncedFwdGroupDecision>>,
        SHARED_SESSION_SHARDS,
    >,
    /// #20306: 64-way sharded per-(ingress_zone, IP) counts for forward
    /// `SyncImport`/`SyncLiveness` rows so idle failover-inherited sessions
    /// still count toward per-source/per-destination limits before lazy
    /// materialization.
    sync_import_limits: Arc<crate::session::SharedSyncImportLimitIndex>,
    len: crate::sharded::PaddedShard<AtomicUsize>,
}

// Pin 128-byte cache-line isolation of each shard cell at compile time (#17269/#18792).
const _: () = assert!(
    std::mem::align_of::<
        crate::sharded::PaddedShard<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    >() == 128
);
const _: () = assert!(
    std::mem::size_of::<
        crate::sharded::PaddedShard<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    >() >= 128
);

impl std::fmt::Debug for ShardedSharedSessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardedSharedSessions")
            .field("len", &self.len())
            .field("shards", &SHARED_SESSION_SHARDS)
            .finish()
    }
}

impl Default for ShardedSharedSessions {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedSharedSessions {
    pub(crate) fn new() -> Self {
        Self {
            shards: crate::sharded::ShardedMap::new(),
            synced_app_ids: crate::sharded::ShardedMap::new(),
            fwd_group_decisions: crate::sharded::ShardedMap::new(),
            sync_import_limits: Arc::new(crate::session::SharedSyncImportLimitIndex::new()),
            len: crate::sharded::PaddedShard::new(AtomicUsize::new(0)),
        }
    }

    /// #20306: shared per-(ingress_zone, IP) count index for forward
    /// `SyncImport`/`SyncLiveness` entries, attached to each worker's
    /// `SessionTable` at launch.
    #[inline]
    pub(crate) fn sync_import_limits(&self) -> Arc<crate::session::SharedSyncImportLimitIndex> {
        Arc::clone(&self.sync_import_limits)
    }

    #[inline]
    fn sync_import_limit_tuple(entry: &SyncedSessionEntry) -> Option<(u32, IpAddr, IpAddr)> {
        if !entry.metadata.is_reverse
            && matches!(
                entry.origin,
                SessionOrigin::SyncImport | SessionOrigin::SyncLiveness
            )
        {
            Some((entry.metadata.ingress_zone, entry.key.src_ip, entry.key.dst_ip))
        } else {
            None
        }
    }

    #[inline]
    fn adjust_sync_import_limit(
        &self,
        before: Option<(u32, IpAddr, IpAddr)>,
        after: Option<(u32, IpAddr, IpAddr)>,
    ) {
        if before == after {
            return;
        }
        if let Some((z, s, d)) = before {
            self.sync_import_limits.dec(z, s, d);
        }
        if let Some((z, s, d)) = after {
            self.sync_import_limits.inc(z, s, d);
        }
    }

    /// #19583: record an HA-synced L7 `app_id` for `key` (cold path only).
    #[inline]
    pub(crate) fn set_synced_app_id(&self, key: &SessionKey, app_id: u16) {
        if app_id == 0 {
            return;
        }
        let mut guard = lock_shared_recover(self.synced_app_ids.shard_for(key).get());
        guard.insert(
            key.clone(),
            SyncedDpiState {
                session_id: 0,
                app_id,
                finalized: true,
                cos_queue_id: None,
                dscp_rewrite: None,
            },
        );
    }

    /// #19978 / #20177 / #20311: publish a locally finalized L7 DPI verdict
    /// (including `FinalizedUnknown` with `app_id == 0` and optional CoS
    /// overrides) into the shared side-table so split-RSS sibling workers adopt
    /// the forward worker's verdict before inspecting reply traffic.
    /// `session_id` binds the verdict to the exact session incarnation; when
    /// nonzero, acquires the primary row shard first (preserving shard -> side
    /// lock order) and declines stale writes against a newer incarnation.
    #[inline]
    pub(crate) fn set_synced_dpi_verdict(
        &self,
        key: &SessionKey,
        session_id: u64,
        app_id: u16,
        cos_queue_id: Option<u8>,
        dscp_rewrite: Option<u8>,
    ) {
        let _row_guard = if session_id != 0 {
            let shard = self.lock_shard_for(key);
            if !shard
                .get(key)
                .is_some_and(|e| e.session_id == 0 || e.session_id == session_id)
            {
                return;
            }
            Some(shard)
        } else {
            None
        };
        let mut guard = lock_shared_recover(self.synced_app_ids.shard_for(key).get());
        guard.insert(
            key.clone(),
            SyncedDpiState {
                session_id,
                app_id,
                finalized: true,
                cos_queue_id,
                dscp_rewrite,
            },
        );
    }

    /// #19978: look up any finalized L7 DPI verdict published by another worker
    /// or HA import for `key`.
    #[inline]
    pub(crate) fn synced_dpi_state(&self, key: &SessionKey) -> Option<SyncedDpiState> {
        let guard = lock_shared_recover(self.synced_app_ids.shard_for(key).get());
        guard.get(key).copied()
    }

    /// #19583: look up any HA-synced L7 `app_id` for `key` (0 if absent).
    /// Test-only wildcard wrapper; production callers use `synced_app_id_for_session`.
    #[cfg(test)]
    #[inline]
    pub(crate) fn synced_app_id(&self, key: &SessionKey) -> u16 {
        let guard = lock_shared_recover(self.synced_app_ids.shard_for(key).get());
        guard.get(key).map(|s| s.app_id).unwrap_or(0)
    }

    /// #20311: incarnation-scoped lookup of a synced L7 `app_id` for `key`.
    /// Returns 0 when the stored verdict belongs to a different nonzero
    /// `session_id`.
    #[inline]
    pub(crate) fn synced_app_id_for_session(&self, key: &SessionKey, session_id: u64) -> u16 {
        let guard = lock_shared_recover(self.synced_app_ids.shard_for(key).get());
        guard
            .get(key)
            .filter(|s| s.session_id == 0 || session_id == 0 || s.session_id == session_id)
            .map(|s| s.app_id)
            .unwrap_or(0)
    }

    /// #19583: remove any synced L7 `app_id` entry when `key` is removed.
    #[inline]
    pub(crate) fn remove_synced_app_id(&self, key: &SessionKey) {
        let mut guard = lock_shared_recover(self.synced_app_ids.shard_for(key).get());
        guard.remove(key);
    }

    /// #19645/#19648/#20311: record or clear an incarnation-scoped shared
    /// forwarding-group `FwdDecision` for `(key, session_id)`. When `session_id`
    /// is nonzero, acquires the primary row shard first (preserving shard ->
    /// side lock order) and declines stale writes against a newer incarnation.
    #[inline]
    pub(crate) fn set_fwd_group_decision_for_session(
        &self,
        key: &SessionKey,
        session_id: u64,
        dec: u16,
    ) {
        let _row_guard = if session_id != 0 {
            let shard = self.lock_shard_for(key);
            if !shard
                .get(key)
                .is_some_and(|e| e.session_id == 0 || e.session_id == session_id)
            {
                return;
            }
            Some(shard)
        } else {
            None
        };
        let mut guard = lock_shared_recover(self.fwd_group_decisions.shard_for(key).get());
        if dec == 0 {
            guard.remove(key);
        } else {
            guard.insert(
                key.clone(),
                SyncedFwdGroupDecision {
                    session_id,
                    decision: dec,
                },
            );
        }
    }

    /// #19645/#19648: test-only wildcard helper (session_id = 0); production
    /// callers use `set_fwd_group_decision_for_session`.
    #[cfg(test)]
    #[inline]
    pub(crate) fn set_fwd_group_decision(&self, key: &SessionKey, dec: u16) {
        self.set_fwd_group_decision_for_session(key, 0, dec);
    }

    /// #20311: incarnation-scoped lookup of a shared forwarding-group
    /// `FwdDecision` for `(key, session_id)` (0 if absent or owned by a
    /// different nonzero incarnation).
    #[inline]
    pub(crate) fn fwd_group_decision_for_session(&self, key: &SessionKey, session_id: u64) -> u16 {
        let guard = lock_shared_recover(self.fwd_group_decisions.shard_for(key).get());
        guard
            .get(key)
            .filter(|s| s.session_id == 0 || session_id == 0 || s.session_id == session_id)
            .map(|s| s.decision)
            .unwrap_or(0)
    }

    /// #19645/#19648: test-only wildcard lookup of any shared forwarding-group
    /// `FwdDecision` for `key` (0 if absent); production callers use
    /// `fwd_group_decision_for_session`.
    #[cfg(test)]
    #[inline]
    pub(crate) fn fwd_group_decision(&self, key: &SessionKey) -> u16 {
        self.fwd_group_decision_for_session(key, 0)
    }

    /// #19645/#19648: remove any shared forwarding-group `FwdDecision` when
    /// `key` is removed.
    #[inline]
    pub(crate) fn remove_fwd_group_decision(&self, key: &SessionKey) {
        let mut guard = lock_shared_recover(self.fwd_group_decisions.shard_for(key).get());
        guard.remove(key);
    }

    #[inline]
    pub(crate) const fn shard_count(&self) -> usize {
        SHARED_SESSION_SHARDS
    }

    #[inline]
    pub(crate) fn shard_index(&self, key: &SessionKey) -> usize {
        self.shards.shard_index_for(key)
    }

    /// Exact number of entries across all 64 shards in O(1) without taking any
    /// shard lock. Maintained strictly under shard locks on insert/remove/clear.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len.get().load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub(crate) fn lock_shard(
        &self,
        index: usize,
    ) -> MutexGuard<'_, FastMap<SessionKey, SyncedSessionEntry>> {
        lock_shared_recover(self.shards.shard_at(index).get())
    }

    #[inline]
    pub(crate) fn lock_shard_for(
        &self,
        key: &SessionKey,
    ) -> MutexGuard<'_, FastMap<SessionKey, SyncedSessionEntry>> {
        lock_shared_recover(self.shards.shard_for(key).get())
    }

    #[inline]
    pub(super) fn lock_shard_for_publish_idx(
        &self,
        index: usize,
    ) -> MutexGuard<'_, FastMap<SessionKey, SyncedSessionEntry>> {
        lock_shared_publish(self.shards.shard_at(index).get())
    }

    #[inline]
    pub(super) fn lock_shard_for_publish(
        &self,
        key: &SessionKey,
    ) -> MutexGuard<'_, FastMap<SessionKey, SyncedSessionEntry>> {
        lock_shared_publish(self.shards.shard_for(key).get())
    }

    /// Insert into an ALREADY-LOCKED shard guard, updating exact atomic `len`.
    /// #19978: when replacing a prior session incarnation (different `session_id`)
    /// on the same 5-tuple, evict stale DPI and forwarding-group side-table rows
    /// to prevent 5-tuple-reuse ABA adoption.
    #[inline]
    pub(crate) fn insert_in_shard(
        &self,
        shard: &mut FastMap<SessionKey, SyncedSessionEntry>,
        key: SessionKey,
        entry: SyncedSessionEntry,
    ) -> Option<SyncedSessionEntry> {
        let new_sid = entry.session_id;
        // #19978 / #20311: evict stale DPI and forwarding-group side-table rows
        // whenever an in-place insert replaces a prior incarnation (different
        // session_id, or different NAT/direction identity on session_id == 0 HA
        // imports).
        let incumbent_replaced = shard.get(&key).is_some_and(|p| {
            p.session_id != new_sid
                || p.decision.nat != entry.decision.nat
                || p.metadata.is_reverse != entry.metadata.is_reverse
        });
        if incumbent_replaced {
            self.remove_synced_app_id(&key);
            self.remove_fwd_group_decision(&key);
        }
        let next_limit = Self::sync_import_limit_tuple(&entry);
        let prev = shard.insert(key, entry);
        let prev_limit = prev.as_ref().and_then(Self::sync_import_limit_tuple);
        self.adjust_sync_import_limit(prev_limit, next_limit);
        if prev.is_none() {
            self.len.get().fetch_add(1, Ordering::AcqRel);
        }
        prev
    }

    /// Remove from an ALREADY-LOCKED shard guard, updating exact atomic `len`.
    #[inline]
    pub(crate) fn remove_in_shard(
        &self,
        shard: &mut FastMap<SessionKey, SyncedSessionEntry>,
        key: &SessionKey,
    ) -> Option<SyncedSessionEntry> {
        let prev = shard.remove(key);
        if let Some(ref removed) = prev {
            self.adjust_sync_import_limit(Self::sync_import_limit_tuple(removed), None);
            self.len.get().fetch_sub(1, Ordering::AcqRel);
            self.remove_synced_app_id(key);
            self.remove_fwd_group_decision(key);
        }
        prev
    }

    #[inline]
    pub(crate) fn insert(
        &self,
        key: SessionKey,
        entry: SyncedSessionEntry,
    ) -> Option<SyncedSessionEntry> {
        let mut shard = self.lock_shard_for(&key);
        self.insert_in_shard(&mut shard, key, entry)
    }

    #[inline]
    pub(crate) fn remove(&self, key: &SessionKey) -> Option<SyncedSessionEntry> {
        let mut shard = self.lock_shard_for(key);
        self.remove_in_shard(&mut shard, key)
    }

    #[inline]
    pub(crate) fn get_cloned(&self, key: &SessionKey) -> Option<SyncedSessionEntry> {
        self.lock_shard_for(key).get(key).cloned()
    }

    #[inline]
    pub(crate) fn contains_key(&self, key: &SessionKey) -> bool {
        self.lock_shard_for(key).contains_key(key)
    }

    #[inline]
    pub(crate) fn with_entry<R>(
        &self,
        key: &SessionKey,
        f: impl FnOnce(Option<&SyncedSessionEntry>) -> R,
    ) -> R {
        let shard = self.lock_shard_for(key);
        f(shard.get(key))
    }

    #[inline]
    pub(crate) fn with_entry_mut<R>(
        &self,
        key: &SessionKey,
        f: impl FnOnce(Option<&mut SyncedSessionEntry>) -> R,
    ) -> R {
        let mut shard = self.lock_shard_for(key);
        let before = shard.get(key).and_then(Self::sync_import_limit_tuple);
        let out = f(shard.get_mut(key));
        let after = shard.get(key).and_then(Self::sync_import_limit_tuple);
        self.adjust_sync_import_limit(before, after);
        out
    }

    /// Strict ascending shard-index lock for any 2-key read (`#18792`).
    /// Dedupes when both keys hash to the same shard.
    pub(crate) fn with_two_keys<R>(
        &self,
        k1: &SessionKey,
        k2: &SessionKey,
        f: impl FnOnce(Option<&SyncedSessionEntry>, Option<&SyncedSessionEntry>) -> R,
    ) -> R {
        let s1 = self.shard_index(k1);
        let s2 = self.shard_index(k2);
        if s1 == s2 {
            let g = self.lock_shard(s1);
            f(g.get(k1), g.get(k2))
        } else if s1 < s2 {
            let g1 = self.lock_shard(s1);
            let g2 = self.lock_shard(s2);
            f(g1.get(k1), g2.get(k2))
        } else {
            let g2 = self.lock_shard(s2);
            let g1 = self.lock_shard(s1);
            f(g1.get(k1), g2.get(k2))
        }
    }

    /// Strict ascending shard-index lock for any 3-key read (`#18792`).
    /// Dedupes identical shard indices so callers never self-deadlock or invert
    /// shard lock order.
    pub(crate) fn with_three_keys<R>(
        &self,
        k1: &SessionKey,
        k2: &SessionKey,
        k3: &SessionKey,
        f: impl FnOnce(
            Option<&SyncedSessionEntry>,
            Option<&SyncedSessionEntry>,
            Option<&SyncedSessionEntry>,
        ) -> R,
    ) -> R {
        let s1 = self.shard_index(k1);
        let s2 = self.shard_index(k2);
        let s3 = self.shard_index(k3);
        let mut order = [s1, s2, s3];
        order.sort_unstable();
        let mut uniq = [0usize; 3];
        let mut len = 0usize;
        for s in order {
            if len == 0 || uniq[len - 1] != s {
                uniq[len] = s;
                len += 1;
            }
        }
        match len {
            1 => {
                let g0 = self.lock_shard(uniq[0]);
                f(g0.get(k1), g0.get(k2), g0.get(k3))
            }
            2 => {
                let g0 = self.lock_shard(uniq[0]);
                let g1 = self.lock_shard(uniq[1]);
                let pick = |s, k| if s == uniq[0] { g0.get(k) } else { g1.get(k) };
                f(pick(s1, k1), pick(s2, k2), pick(s3, k3))
            }
            _ => {
                let g0 = self.lock_shard(uniq[0]);
                let g1 = self.lock_shard(uniq[1]);
                let g2 = self.lock_shard(uniq[2]);
                let pick = |s, k| {
                    if s == uniq[0] {
                        g0.get(k)
                    } else if s == uniq[1] {
                        g1.get(k)
                    } else {
                        g2.get(k)
                    }
                };
                f(pick(s1, k1), pick(s2, k2), pick(s3, k3))
            }
        }
    }

    /// Strict ascending shard-index lock for a guarded single-target mutation
    /// (e.g. `publish_shared_reverse_session_if`, checking `guard_key` while
    /// inserting `target_key`). Dedupes when `s_guard == s_target`.
    pub(super) fn with_guarded_target_shard<R>(
        &self,
        guard_key: &SessionKey,
        target_key: &SessionKey,
        publish_counted: bool,
        admit: impl FnOnce(Option<&SyncedSessionEntry>) -> bool,
        mutate: impl FnOnce(&mut FastMap<SessionKey, SyncedSessionEntry>) -> R,
    ) -> Option<R> {
        let sg = self.shard_index(guard_key);
        let st = self.shard_index(target_key);
        let lock_idx = |idx: usize| {
            if publish_counted && idx == st {
                self.lock_shard_for_publish_idx(idx)
            } else {
                self.lock_shard(idx)
            }
        };
        if sg == st {
            let mut g = lock_idx(st);
            if !admit(g.get(guard_key)) {
                return None;
            }
            Some(mutate(&mut g))
        } else if sg < st {
            let gg = lock_idx(sg);
            let mut gt = lock_idx(st);
            if !admit(gg.get(guard_key)) {
                return None;
            }
            Some(mutate(&mut gt))
        } else {
            let mut gt = lock_idx(st);
            let gg = lock_idx(sg);
            if !admit(gg.get(guard_key)) {
                return None;
            }
            Some(mutate(&mut gt))
        }
    }

    /// #18792: record `worker_id` as holding a live materialized copy of `key`
    /// in its `SessionTable`. No-op if the entry is absent or `worker_id >= 128`.
    #[inline]
    pub(crate) fn mark_materialized_worker(&self, key: &SessionKey, worker_id: u32) {
        let Some(bit) = 1u128.checked_shl(worker_id) else {
            return;
        };
        let mut shard = self.lock_shard_for(key);
        if let Some(entry) = shard.get_mut(key) {
            entry.materialized_workers |= bit;
        }
    }

    /// #18792: clear `worker_id`'s materialized bit on `key` (on worker-local
    /// remove/reap). No-op if the entry is absent or `worker_id >= 128`.
    #[inline]
    pub(crate) fn clear_materialized_worker(&self, key: &SessionKey, worker_id: u32) {
        self.clear_materialized_worker_for_incarnation(key, worker_id, 0);
    }

    /// #18792 Phase 2: ABA-safe variant of [`Self::clear_materialized_worker`].
    /// Clears `worker_id`'s bit ONLY when `expected_session_id == 0` or the
    /// current shared row still carries `expected_session_id`, closing the ABA
    /// window where a delayed local reap clears a replacement incarnation's bit.
    #[inline]
    pub(crate) fn clear_materialized_worker_for_incarnation(
        &self,
        key: &SessionKey,
        worker_id: u32,
        expected_session_id: u64,
    ) {
        let Some(bit) = 1u128.checked_shl(worker_id) else {
            return;
        };
        let mut shard = self.lock_shard_for(key);
        if let Some(entry) = shard.get_mut(key)
            && (expected_session_id == 0 || entry.session_id == expected_session_id)
        {
            entry.materialized_workers &= !bit;
        }
    }

    /// #18792: clear `worker_id`'s materialized bit across all 64 shards
    /// (called on dead-worker / generation retirement), locking one shard at a time.
    pub(crate) fn retire_materialized_worker(&self, worker_id: u32) {
        let Some(bit) = 1u128.checked_shl(worker_id) else {
            return;
        };
        for idx in 0..SHARED_SESSION_SHARDS {
            let mut shard = self.lock_shard(idx);
            for entry in shard.values_mut() {
                entry.materialized_workers &= !bit;
            }
        }
    }

    /// Clear every shard one at a time in ascending index order, decrementing
    /// `len` accurately under each shard lock.
    pub(crate) fn clear(&self) {
        for idx in 0..SHARED_SESSION_SHARDS {
            let mut shard = self.lock_shard(idx);
            let n = shard.len();
            if n > 0 {
                for entry in shard.values() {
                    if let Some((z, s, d)) = Self::sync_import_limit_tuple(entry) {
                        self.sync_import_limits.dec(z, s, d);
                    }
                }
                shard.clear();
                self.len.get().fetch_sub(n, Ordering::AcqRel);
            }
            lock_shared_recover(self.synced_app_ids.shard_at(idx).get()).clear();
            lock_shared_recover(self.fwd_group_decisions.shard_at(idx).get()).clear();
        }
    }

    /// Lock all 64 shards in ascending index order, invoke `f` while every
    /// shard is held (used only by cold full-clear paths that must clear
    /// secondary indexes atomically with the primary table), then release all
    /// shards.
    pub(crate) fn clear_all_locked_with(&self, f: impl FnOnce()) {
        let mut guards = Vec::with_capacity(SHARED_SESSION_SHARDS);
        for idx in 0..SHARED_SESSION_SHARDS {
            guards.push(self.lock_shard(idx));
        }
        let mut removed = 0usize;
        for guard in &mut guards {
            removed += guard.len();
            guard.clear();
        }
        if removed > 0 {
            self.len.get().fetch_sub(removed, Ordering::AcqRel);
        }
        self.sync_import_limits.clear();
        for idx in 0..SHARED_SESSION_SHARDS {
            lock_shared_recover(self.synced_app_ids.shard_at(idx).get()).clear();
            lock_shared_recover(self.fwd_group_decisions.shard_at(idx).get()).clear();
        }
        f();
        drop(guards);
    }

    /// Walk all 64 shards one shard at a time (releasing each shard lock before
    /// acquiring the next).
    pub(crate) fn for_each_shard(
        &self,
        mut f: impl FnMut(usize, &FastMap<SessionKey, SyncedSessionEntry>),
    ) {
        for idx in 0..SHARED_SESSION_SHARDS {
            let shard = self.lock_shard(idx);
            f(idx, &shard);
        }
    }

    /// Walk all 64 shards mutably one shard at a time. Callers MUST NOT insert
    /// or remove keys directly on the passed map (use `insert_in_shard` /
    /// `remove_in_shard` if mutating cardinality).
    pub(crate) fn for_each_shard_mut(
        &self,
        mut f: impl FnMut(usize, &mut FastMap<SessionKey, SyncedSessionEntry>),
    ) {
        for idx in 0..SHARED_SESSION_SHARDS {
            let mut shard = self.lock_shard(idx);
            f(idx, &mut shard);
        }
    }

    /// Snapshot all entries across all 64 shards (one shard locked at a time).
    pub(crate) fn snapshot_entries(&self) -> Vec<SyncedSessionEntry> {
        let mut out = Vec::with_capacity(self.len());
        self.for_each_shard(|_, shard| {
            out.extend(shard.values().cloned());
        });
        out
    }

    /// Snapshot up to `limit` keys across all shards (one shard locked at a time).
    pub(crate) fn take_keys(&self, limit: usize) -> Vec<SessionKey> {
        if limit == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(limit.min(self.len()));
        for idx in 0..SHARED_SESSION_SHARDS {
            if out.len() >= limit {
                break;
            }
            let shard = self.lock_shard(idx);
            for key in shard.keys() {
                out.push(key.clone());
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    /// Collect cloned keys matching `pred`, walking one shard at a time.
    pub(crate) fn collect_keys_where(
        &self,
        mut pred: impl FnMut(&SessionKey, &SyncedSessionEntry) -> bool,
    ) -> Vec<SessionKey> {
        let mut out = Vec::new();
        self.for_each_shard(|_, shard| {
            for (k, v) in shard.iter() {
                if pred(k, v) {
                    out.push(k.clone());
                }
            }
        });
        out
    }

    /// Return `true` if any entry in any shard matches `pred` (short-circuiting,
    /// locking one shard at a time).
    pub(crate) fn any_entry(
        &self,
        mut pred: impl FnMut(&SessionKey, &SyncedSessionEntry) -> bool,
    ) -> bool {
        for idx in 0..SHARED_SESSION_SHARDS {
            let shard = self.lock_shard(idx);
            if shard.iter().any(|(k, v)| pred(k, v)) {
                return true;
            }
        }
        false
    }

    /// Test-only: poison every shard's mutex so poison-recovery tests exercise
    /// `lock_shared_recover` on whichever shard the test key hashes to.
    #[cfg(test)]
    pub(crate) fn poison_all_shards_for_test(self: &Arc<Self>) {
        for idx in 0..SHARED_SESSION_SHARDS {
            let me = Arc::clone(self);
            let _ = std::thread::spawn(move || {
                let _guard = me.shards.shard_at(idx).get().lock().unwrap();
                panic!("intentional poison for test");
            })
            .join();
        }
    }

    /// Test-only: poison the specific shard that owns `key`.
    #[cfg(test)]
    pub(crate) fn poison_shard_for_key_for_test(self: &Arc<Self>, key: &SessionKey) {
        let idx = self.shard_index(key);
        let me = Arc::clone(self);
        let _ = std::thread::spawn(move || {
            let _guard = me.shards.shard_at(idx).get().lock().unwrap();
            panic!("intentional poison for test");
        })
        .join();
    }

    /// Test-only: whether the shard owning `key` is currently poisoned.
    #[cfg(test)]
    pub(crate) fn is_shard_poisoned_for_test(&self, key: &SessionKey) -> bool {
        self.shards.shard_for(key).get().is_poisoned()
    }

    /// Test-only: non-blocking lock attempt on the shard owning `key`.
    #[cfg(test)]
    pub(crate) fn try_lock_shard_for_test(
        &self,
        key: &SessionKey,
    ) -> std::sync::TryLockResult<MutexGuard<'_, FastMap<SessionKey, SyncedSessionEntry>>> {
        self.shards.shard_for(key).get().try_lock()
    }

    /// Test-only: verify every one of the 64 shards is currently unlocked.
    #[cfg(test)]
    pub(crate) fn all_shards_unlocked_for_test(&self) -> bool {
        for idx in 0..SHARED_SESSION_SHARDS {
            if self.shards.shard_at(idx).get().try_lock().is_err() {
                return false;
            }
        }
        true
    }

    /// Test-only: collect all keys across all 64 shards.
    #[cfg(test)]
    pub(crate) fn keys_for_test(&self) -> Vec<SessionKey> {
        let mut out = Vec::with_capacity(self.len());
        self.for_each_shard(|_, shard| {
            out.extend(shard.keys().cloned());
        });
        out
    }

    /// Test-only: acquire all 64 shards in strict ascending order, returning a
    /// `Result<ShardedTestGuard<'_>, std::sync::PoisonError<ShardedTestGuard<'_>>>`
    /// matching `Mutex::lock()` semantics (including poison propagation) while
    /// keeping `self.len` exact across test-driven `insert`/`remove`/`clear`.
    #[cfg(test)]
    pub(crate) fn lock(
        &self,
    ) -> std::sync::LockResult<ShardedTestGuard<'_>> {
        let mut guards = Vec::with_capacity(SHARED_SESSION_SHARDS);
        let mut poisoned = false;
        for idx in 0..SHARED_SESSION_SHARDS {
            match self.shards.shard_at(idx).get().lock() {
                Ok(g) => guards.push(g),
                Err(p) => {
                    poisoned = true;
                    guards.push(p.into_inner());
                }
            }
        }
        let guard = ShardedTestGuard {
            parent: self,
            guards,
        };
        if poisoned {
            Err(std::sync::PoisonError::new(guard))
        } else {
            Ok(guard)
        }
    }

    /// Test-only poison-recovering equivalent of `lock_shared_recover(&synced)`.
    #[cfg(test)]
    pub(crate) fn lock_recover_for_test(&self) -> ShardedTestGuard<'_> {
        match self.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }
}

/// Test-only guard over all 64 shards of `ShardedSharedSessions` providing
/// familiar `HashMap`-like lookup/mutation helpers that keep `len` exact.
#[cfg(test)]
pub(crate) struct ShardedTestGuard<'a> {
    parent: &'a ShardedSharedSessions,
    guards: Vec<MutexGuard<'a, FastMap<SessionKey, SyncedSessionEntry>>>,
}

#[cfg(test)]
impl<'a> ShardedTestGuard<'a> {
    pub(crate) fn len(&self) -> usize {
        self.guards.iter().map(|g| g.len()).sum()
    }

    pub(crate) fn hasher(&self) -> &crate::hot_hash_seed::HotPathSeededState {
        self.guards[0].hasher()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.guards.iter().all(|g| g.is_empty())
    }

    pub(crate) fn contains_key(&self, key: &SessionKey) -> bool {
        let idx = self.parent.shard_index(key);
        self.guards[idx].contains_key(key)
    }

    pub(crate) fn get(&self, key: &SessionKey) -> Option<&SyncedSessionEntry> {
        let idx = self.parent.shard_index(key);
        self.guards[idx].get(key)
    }

    pub(crate) fn get_mut(&mut self, key: &SessionKey) -> Option<&mut SyncedSessionEntry> {
        let idx = self.parent.shard_index(key);
        self.guards[idx].get_mut(key)
    }

    pub(crate) fn insert(
        &mut self,
        key: SessionKey,
        entry: SyncedSessionEntry,
    ) -> Option<SyncedSessionEntry> {
        let idx = self.parent.shard_index(&key);
        let prev = self.guards[idx].insert(key, entry);
        if prev.is_none() {
            self.parent.len.get().fetch_add(1, Ordering::AcqRel);
        }
        prev
    }

    pub(crate) fn remove(&mut self, key: &SessionKey) -> Option<SyncedSessionEntry> {
        let idx = self.parent.shard_index(key);
        let prev = self.guards[idx].remove(key);
        if prev.is_some() {
            self.parent.len.get().fetch_sub(1, Ordering::AcqRel);
        }
        prev
    }

    pub(crate) fn clear(&mut self) {
        let mut removed = 0usize;
        for g in &mut self.guards {
            removed += g.len();
            g.clear();
        }
        if removed > 0 {
            self.parent.len.get().fetch_sub(removed, Ordering::AcqRel);
        }
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &SessionKey> {
        self.guards.iter().flat_map(|g| g.keys())
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &SyncedSessionEntry> {
        self.guards.iter().flat_map(|g| g.values())
    }

    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut SyncedSessionEntry> {
        self.guards.iter_mut().flat_map(|g| g.values_mut())
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&SessionKey, &SyncedSessionEntry)> {
        self.guards.iter().flat_map(|g| g.iter())
    }
}

#[cfg(test)]
impl<'a> std::ops::Index<&SessionKey> for ShardedTestGuard<'a> {
    type Output = SyncedSessionEntry;

    fn index(&self, key: &SessionKey) -> &Self::Output {
        self.get(key).expect("no entry found for key")
    }
}

#[cfg(test)]
impl<'a> std::ops::IndexMut<&SessionKey> for ShardedTestGuard<'a> {
    fn index_mut(&mut self, key: &SessionKey) -> &mut Self::Output {
        self.get_mut(key).expect("no entry found for key")
    }
}
