//! #15956: sharded live-flow map (Phase-2 of #2852).
//!
//! `live_by_flow` was the residual bottleneck: one
//! `Mutex<PortAllocatorLiveState>` serialized every new-flow
//! alloc/release (measured p50 391ns @M=1 -> 12,928ns @M=8, ~59%
//! contended @M=8). The flow map now lives in 16 cache-padded shards
//! selected by the process-keyed hot-path hash of the flow key;
//! persistent-lease / ownership / GC state stays in the retained `live` RwLock.
//! PAT admission also takes the
//! `live` write guard to make the reverse-identity check and owner
//! publication atomic with the flow insert: it tries the guard first,
//! and falls back to the serialized path on contention.
//!
//! Cap exactness (fold 2): the shared ADMISSION counter is the
//! one atomic every new-slot path must win before inserting —
//! `admit_one` does `fetch_add(1)` and rolls back when the
//! result exceeds `max_tracked_flows`, so two paths on
//! DIFFERENT shards (e.g. a displaced restore and a fast-path
//! insert, both at cap-1) cannot both pass a `len()` check and
//! overshoot. Replacements of an existing key consume no slot
//! and never touch the counter. `len()` (the exact tracked
//! count, bumped only on actual insert/remove under a shard
//! lock) remains the value `live_flow_count` reports; the
//! admission counter is >= it by at most the in-flight admits
//! between `fetch_add` and insert, each of which either lands
//! or rolls back. Never overshoots, never falsely exhausts
//! once in-flight admits settle (#4676 F4).
//! Holder-mask mutation stays under the shard write lock.
//! Lock order: writers take the retained `live` RwLock write guard
//! BEFORE a shard, never while holding one. Fast non-persistent
//! admission uses `try_write` and holds the guard with one flow shard
//! across the ownership check, cap check, owner publish, and insert;
//! on live-write contention it releases the unpublished candidate and
//! falls back to the serialized path. The shard mutex itself can block.
//! A same-flow race cannot slip between check and insert. `std::Mutex`
//! is not reentrant, so a shard guard must never be re-acquired for the
//! same flow while one is held, and a helper that inserts/removes under
//! the shard must be given the held guard (the `*_in_shard` forms),
//! never let to lock again. Read-only `live` consumers still use the
//! RwLock read guard and can run concurrently with one another; PAT
//! admission is no longer a read-only consumer.

use super::{LiveAllocation, NatHolder};
use crate::nat::SourceNatFlowKey;
use crate::sharded::ShardedMap;
#[cfg(test)]
use crate::sharded::shard_index_with_seed;
use rustc_hash::FxHashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

pub(in crate::nat::allocator) const LIVE_SHARDS: usize = 16;

#[cfg(test)]
pub(in crate::nat::allocator) fn live_shard_index(flow: &SourceNatFlowKey) -> usize {
    shard_index_with_seed::<SourceNatFlowKey, LIVE_SHARDS>(
        flow,
        crate::hot_hash_seed::hot_path_hash_seed(),
    )
}
// Visible to `nat::` (not just the allocator) so the cfg(test)
// `debug_hold_flow_shard` guard type can be named by nat tests.
#[derive(Debug, Default)]
pub(in crate::nat) struct LiveFlowShard {
    pub(in crate::nat::allocator) map: FxHashMap<SourceNatFlowKey, LiveAllocation>,
}

// The map type legacy code names as `live.live_by_flow`. Every
// method delegates to exactly one shard (or all shards for
// len/iter/clear), preserving the old FxHashMap semantics.
#[derive(Debug)]
pub(in crate::nat::allocator) struct LiveFlowMap {
    pub(in crate::nat::allocator) shards: ShardedMap<SourceNatFlowKey, Mutex<LiveFlowShard>, LIVE_SHARDS>,
    // Kimi #17269: the cross-worker node-wide counters get the same
    // 128-byte isolation as the shards (issue requires padding them too).
    // #19843: lower 32 bits track total live flows; upper 32 bits track
    // bitmap-backed (non-address-only) flows so `audit_consistency` reads
    // both atomically with zero extra fast-path atomics or cache lines.
    pub(in crate::nat::allocator) count: crate::sharded::PaddedShard<AtomicU64>,
    /// Fold 2: shared atomic admission counter (see module doc).
    /// Incremented ONLY by `admit_one`, decremented ONLY by a
    /// successful record removal (`remove_in_shard`) or an
    /// `unadmit_one` rollback of an admission whose insert
    /// never landed.
    admission: crate::sharded::PaddedShard<AtomicUsize>,
}

impl Default for LiveFlowMap {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveFlowMap {
    const COUNT_MASK: u64 = 0xffff_ffff;
    const BITMAP_BACKED_UNIT: u64 = 1u64 << 32;

    pub(in crate::nat::allocator) fn new() -> Self {
        Self {
            shards: ShardedMap::new(),
            count: crate::sharded::PaddedShard::new(AtomicU64::new(0)),
            admission: crate::sharded::PaddedShard::new(AtomicUsize::new(0)),
        }
    }

    #[inline]
    fn record_insert(&self, prev: Option<LiveAllocation>, alloc: LiveAllocation) {
        match prev {
            None => {
                let delta = if alloc.address_only {
                    1u64
                } else {
                    Self::BITMAP_BACKED_UNIT | 1u64
                };
                self.count.get().fetch_add(delta, Ordering::Relaxed);
            }
            Some(old) if old.address_only != alloc.address_only => {
                if alloc.address_only {
                    self.count
                        .get()
                        .fetch_sub(Self::BITMAP_BACKED_UNIT, Ordering::Relaxed);
                } else {
                    self.count
                        .get()
                        .fetch_add(Self::BITMAP_BACKED_UNIT, Ordering::Relaxed);
                }
            }
            Some(_) => {}
        }
    }

    #[inline]
    fn record_remove(&self, removed: LiveAllocation) {
        let delta = if removed.address_only {
            1u64
        } else {
            Self::BITMAP_BACKED_UNIT | 1u64
        };
        self.count.get().fetch_sub(delta, Ordering::Relaxed);
    }

    /// Current admission-counter value (test seam: proves the
    /// counter settles back to the tracked count, never leaks).
    pub(in crate::nat::allocator) fn admission_count(&self) -> usize {
        self.admission.get().load(Ordering::Relaxed)
    }


    /// Fold 2: atomically claim one tracked-flow slot against
    /// `max_tracked`. `fetch_add` first; if the claim takes the
    /// counter PAST the cap, roll it back and refuse. Two
    /// racers on different shards at cap-1: exactly one wins.
    /// The winner MUST insert the record promptly (same lock
    /// discipline as its caller) — removal of the admitted
    /// record is the release (see `remove_in_shard`).
    pub(in crate::nat::allocator) fn admit_one(&self, max_tracked: usize) -> bool {
        if self.admission.get().fetch_add(1, Ordering::Relaxed) >= max_tracked {
            self.admission.get().fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Fold 2: roll back a successful `admit_one` whose insert
    /// did NOT land (caller abandoned the admission). Exactly
    /// one rollback per admit; never call after the record was
    /// inserted (its removal releases instead).
    pub(in crate::nat::allocator) fn unadmit_one(&self) {
        self.admission.get().fetch_sub(1, Ordering::Relaxed);
    }

    pub(in crate::nat::allocator) fn shard_guard<'a>(
        &'a self,
        flow: &SourceNatFlowKey,
    ) -> MutexGuard<'a, LiveFlowShard> {
        self.shards.shard_for(flow).lock()
    }

    fn write_shard(
        &self,
        flow: &SourceNatFlowKey,
    ) -> MutexGuard<'_, LiveFlowShard> {
        self.shard_guard(flow)
    }

    pub(in crate::nat::allocator) fn get(
        &self,
        flow: &SourceNatFlowKey,
    ) -> Option<LiveAllocation> {
        self.shard_guard(flow).map.get(flow).copied()
    }

    pub(in crate::nat::allocator) fn len(&self) -> usize {
        (self.count.get().load(Ordering::Relaxed) & Self::COUNT_MASK) as usize
    }

    /// Atomic snapshot of `(total_live_flows, bitmap_backed_flows)` (#19843).
    pub(in crate::nat::allocator) fn counts(&self) -> (usize, usize) {
        let packed = self.count.get().load(Ordering::Relaxed);
        (
            (packed & Self::COUNT_MASK) as usize,
            (packed >> 32) as usize,
        )
    }

    /// Exact-cap admission under a HELD shard guard (fold 2):
    /// replacing an existing key consumes no slot and always
    /// succeeds; a NEW key must first win the shared atomic
    /// admission counter (`admit_one`), so racers on different
    /// shards at cap-1 cannot both insert. Returns false (cap
    /// reached) without inserting.
    pub(in crate::nat::allocator) fn try_insert_in_shard(
        &self,
        shard: &mut LiveFlowShard,
        flow: SourceNatFlowKey,
        alloc: LiveAllocation,
        max_tracked: usize,
    ) -> bool {
        if shard.map.contains_key(&flow) {
            let prev = shard.map.insert(flow, alloc);
            self.record_insert(prev, alloc);
            return true;
        }
        if !self.admit_one(max_tracked) {
            return false;
        }
        self.insert_admitted_in_shard(shard, flow, alloc);
        true
    }

    /// Insert a NEW key whose tracked-flow slot was ALREADY
    /// claimed via `admit_one` by the caller (fold 3: paths that
    /// must admit before creating lease state). Bumps only the
    /// tracked count — the admission slot is the caller's claim,
    /// released when this record is removed. Must not be used
    /// for a key already present (that is a replacement and
    /// would strand the caller's claim).
    pub(in crate::nat::allocator) fn insert_admitted_in_shard(
        &self,
        shard: &mut LiveFlowShard,
        flow: SourceNatFlowKey,
        alloc: LiveAllocation,
    ) {
        let prev = shard.map.insert(flow, alloc);
        debug_assert!(prev.is_none(), "admitted insert must be a new key");
        self.record_insert(prev, alloc);
    }

    /// Counted shard write guard for the #4800/#17036 flow-shard
    /// telemetry pair: callers that previously went through
    /// `lock_live()` for a flow-only critical section use this so
    /// acquisitions and contended acquisitions stay comparable as a
    /// pair within the shard domain.
    pub(in crate::nat::allocator) fn write_shard_counted<'a>(
        &'a self,
        flow: &SourceNatFlowKey,
        acquisitions: &std::sync::atomic::AtomicU64,
        contended: &std::sync::atomic::AtomicU64,
    ) -> MutexGuard<'a, LiveFlowShard> {
        acquisitions.fetch_add(1, Ordering::Relaxed);
        let shard = self.shards.shard_for(flow).get();
        match shard.try_lock() {
            Ok(g) => return g,
            Err(std::sync::TryLockError::Poisoned(p)) => return p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
        contended.fetch_add(1, Ordering::Relaxed);
        shard.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(in crate::nat::allocator) fn insert_in_shard(
        &self,
        shard: &mut LiveFlowShard,
        flow: SourceNatFlowKey,
        alloc: LiveAllocation,
    ) -> Option<LiveAllocation> {
        let prev = shard.map.insert(flow, alloc);
        self.record_insert(prev, alloc);
        prev
    }

    /// Remove under a HELD shard guard: removing an actual
    /// record releases BOTH the tracked count and the admission
    /// slot it was admitted with (fold 2 pairing).
    pub(in crate::nat::allocator) fn remove_in_shard(
        &self,
        shard: &mut LiveFlowShard,
        flow: &SourceNatFlowKey,
    ) -> Option<LiveAllocation> {
        let prev = shard.map.remove(flow);
        if let Some(removed) = prev {
            self.record_remove(removed);
            self.admission.get().fetch_sub(1, Ordering::Relaxed);
        }
        prev
    }

    pub(in crate::nat::allocator) fn get_in_shard(
        &self,
        shard: &LiveFlowShard,
        flow: &SourceNatFlowKey,
    ) -> Option<LiveAllocation> {
        shard.map.get(flow).copied()
    }

    /// Holder-mask drop under a HELD shard guard (#6211 F2 + #18792
    /// `SharedAuthority` semantics in `drop_holder_locked`): returns true when
    /// other holders (worker bits or `shared_held`) remain and the record must
    /// survive.
    pub(in crate::nat::allocator) fn drop_holder_in_shard(
        &self,
        shard: &mut LiveFlowShard,
        flow: &SourceNatFlowKey,
        existing: LiveAllocation,
        holder: NatHolder,
    ) -> bool {
        if existing.is_empty() {
            return false;
        }
        let remaining_holders = existing.holders & !holder.bit();
        let remaining_shared = existing.shared_held && !holder.is_shared_authority();
        if remaining_holders == 0 && !remaining_shared {
            return false;
        }
        if let Some(slot) = shard.map.get_mut(flow) {
            slot.holders = remaining_holders;
            slot.shared_held = remaining_shared;
        }
        true
    }
    /// Raw shard write guard for sites that held the old single
    /// mutex across a `get_mut` block (holder OR + read). The
    /// guard is the exact analogue of the old `&mut` borrow:
    /// same-flow atomicity, no cross-flow serialization.
    pub(in crate::nat::allocator) fn get_mut_shard(
        &self,
        flow: &SourceNatFlowKey,
    ) -> MutexGuard<'_, LiveFlowShard> {
        self.write_shard(flow)
    }


    /// Snapshot of all entries (cold paths: retire_worker, snapshot
    /// debug walks). Locks each shard's mutex in index order.
    pub(in crate::nat::allocator) fn entries(
        &self,
    ) -> Vec<(SourceNatFlowKey, LiveAllocation)> {
        let mut out = Vec::new();
        for shard in self.shards.shards() {
            let guard = shard.lock();
            out.extend(guard.map.iter().map(|(k, v)| (*k, *v)));
        }
        out
    }

}

