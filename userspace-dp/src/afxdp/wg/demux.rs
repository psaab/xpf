//! Lock-free dynamically sharded WireGuard session demultiplexing table (#19783).
//!
//! Replaces the single monolithic `ArcSwap<FxHashMap<u32, Arc<WgSession>>>`
//! whose copy-on-write updates cloned the entire receiver-index table on every
//! handshake installation and slot eviction (O(P^2) entry copies during fleet
//! convergence and O(P) per rekey rotation).
//!
//! ## Architecture & HPC Invariants
//! - **Cache-line isolation**: `DemuxTable` is `#[repr(C, align(64))]` with
//!   `dir` (read-mostly RX directory pointer) and `len` (slow-path writer
//!   count) wrapped in `CachePadded<T>` (`#[repr(align(64))]`), preventing
//!   MESI invalidation of `dir` across RX worker cores during slow-path
//!   rekeys or adjacent `WgEngine::reconcile_lock` contention.
//! - **Single-allocation L1-compact buckets**: `DemuxBucket` inlines the 1-
//!   and 2-entry common cases (`One`, `Two`, `size_of::<DemuxBucket>() <= 48`
//!   so `ArcInner` + `DemuxBucket` fits in one <= 64B cache-line allocation
//!   with zero secondary pointer chase); `Many` spills >= 3 entries to a
//!   boxed slice.
//! - **Hot-path reads (`load_bucket` / `load_dir` + `get`)**: wait-free /
//!   lock-free `ArcSwap` + `ArcSwapOption` guard loads. Zero `Mutex`/`RwLock`,
//!   zero heap allocations, and zero per-packet `Arc` refcount bounces.
//!   Single-packet `load_bucket` drops the `DemuxDirectory` guard before AEAD.
//! - **Per-table keyed hashing**: `DemuxTable::new()` seeds each instance with
//!   a CSPRNG `u32` XORed before the bijective Murmur3 `mix32` finalizer,
//!   defeating deterministic bucket-collapse inputs.
//! - **Slow-path writes (serialized under `WgEngine::reconcile_lock`)**:
//!   - Steady-state insert / remove touches ONLY the affected shard bucket
//!     (O(1) expected entry copies).
//!   - Dynamic power-of-two directory growth (doubling when `len > shards`)
//!     and hysteresis shrinking (halving when `len * 8 <= shards`) yield
//!     O(1) amortized entry copies across arbitrary fleet sizes (O(P) total
//!     for P-peer convergence, never O(P^2)).
//!   - Every resize (grow, single-key shrink, and batch-remove shrink) builds
//!     a fresh `DemuxDirectory` without mutating the superseded directory, so
//!     concurrent readers holding a guard on the old directory observe a
//!     complete, consistent pre-resize snapshot.

use super::session::WgSession;
use arc_swap::{ArcSwap, ArcSwapOption};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(test)]
use rustc_hash::FxHashMap;
#[cfg(test)]
use std::sync::atomic::AtomicU64;

/// Minimum power-of-two shard directory width (16 shards = 128 bytes of
/// atomic pointers, keeping small engines lightweight).
const MIN_SHARDS: usize = 16;

/// Cache-line padding wrapper isolating read-mostly hot fields from
/// writer-mutated fields to prevent false sharing.
#[repr(align(64))]
pub(in crate::afxdp::wg) struct CachePadded<T>(pub(in crate::afxdp::wg) T);

/// Murmur3 32-bit bijective finalizer: distributes sequential, strided, and
/// CSPRNG-allocated `local_index` values uniformly across power-of-two shards.
#[inline]
fn mix32(mut x: u32) -> usize {
    x ^= x >> 16;
    x = x.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 13;
    x = x.wrapping_mul(0xc2b2_ae35);
    x ^= x >> 16;
    x as usize
}

/// Generate a per-table random 32-bit hash seed via OS CSPRNG, falling back to
/// an address-derived mix if `getrandom` is ever unavailable.
fn random_seed() -> u32 {
    let mut buf = [0u8; 4];
    if getrandom::getrandom(&mut buf).is_ok() {
        u32::from_ne_bytes(buf)
    } else {
        let addr = (&buf as *const [u8; 4] as usize) as u32;
        mix32(addr ^ 0x9e37_79b9) as u32
    }
}

/// Immutable per-shard bucket stored behind `ArcSwapOption`.
///
/// Inlines the 1- and 2-entry common cases (representing ~89% of populated
/// shards at load factor <= 1.0) so `ArcInner` (16B) + `DemuxBucket` (<= 48B)
/// fits in one <= 64B cache-line allocation with zero secondary pointer chase.
pub(in crate::afxdp::wg) enum DemuxBucket {
    One((u32, Arc<WgSession>)),
    Two([(u32, Arc<WgSession>); 2]),
    Many(Box<[(u32, Arc<WgSession>)]>),
}

impl DemuxBucket {
    #[inline]
    fn as_slice(&self) -> &[(u32, Arc<WgSession>)] {
        match self {
            Self::One(entry) => std::slice::from_ref(entry),
            Self::Two(entries) => entries.as_slice(),
            Self::Many(entries) => entries,
        }
    }

    #[inline]
    fn get(&self, local_index: u32) -> Option<&Arc<WgSession>> {
        match self {
            Self::One((k, v)) => (*k == local_index).then_some(v),
            Self::Two([(k0, v0), (k1, v1)]) => {
                if *k0 == local_index {
                    Some(v0)
                } else if *k1 == local_index {
                    Some(v1)
                } else {
                    None
                }
            }
            Self::Many(entries) => {
                for (k, v) in entries.iter() {
                    if *k == local_index {
                        return Some(v);
                    }
                }
                None
            }
        }
    }

    fn from_vec(mut entries: Vec<(u32, Arc<WgSession>)>) -> Option<Arc<Self>> {
        match entries.len() {
            0 => None,
            1 => Some(Arc::new(Self::One(entries.pop().expect("len == 1")))),
            2 => {
                let b = entries.pop().expect("len == 2");
                let a = entries.pop().expect("len == 1");
                Some(Arc::new(Self::Two([a, b])))
            }
            _ => Some(Arc::new(Self::Many(entries.into_boxed_slice()))),
        }
    }
}

/// Borrowed guard over a single shard bucket. Holds zero locks and performs
/// zero `Arc` refcount increments on the `arc-swap` fast path.
pub(in crate::afxdp::wg) struct BucketGuard {
    guard: arc_swap::Guard<Option<Arc<DemuxBucket>>>,
}

impl BucketGuard {
    #[inline]
    pub(in crate::afxdp::wg) fn get(&self, local_index: u32) -> Option<&Arc<WgSession>> {
        self.guard.as_ref()?.get(local_index)
    }
}

/// Power-of-two array of lock-free `ArcSwapOption<DemuxBucket>` shards.
pub(in crate::afxdp::wg) struct DemuxDirectory {
    mask: usize,
    seed: u32,
    shards: Box<[ArcSwapOption<DemuxBucket>]>,
}

impl DemuxDirectory {
    fn empty(num_shards: usize, seed: u32) -> Self {
        debug_assert!(num_shards.is_power_of_two() && num_shards >= MIN_SHARDS);
        let mut shards = Vec::with_capacity(num_shards);
        for _ in 0..num_shards {
            shards.push(ArcSwapOption::empty());
        }
        Self {
            mask: num_shards - 1,
            seed,
            shards: shards.into_boxed_slice(),
        }
    }

    #[inline]
    fn shard_index(&self, local_index: u32) -> usize {
        mix32(local_index ^ self.seed) & self.mask
    }

    #[inline]
    pub(in crate::afxdp::wg) fn load_bucket(&self, local_index: u32) -> BucketGuard {
        BucketGuard {
            guard: self.shards[self.shard_index(local_index)].load(),
        }
    }

    #[inline]
    pub(in crate::afxdp::wg) fn contains_key(&self, local_index: u32) -> bool {
        self.load_bucket(local_index).get(local_index).is_some()
    }
}

/// Lock-free dynamically sharded receiver-index demux table.
#[repr(C, align(64))]
pub(in crate::afxdp::wg) struct DemuxTable {
    pub(in crate::afxdp::wg) dir: CachePadded<ArcSwap<DemuxDirectory>>,
    pub(in crate::afxdp::wg) len: CachePadded<AtomicUsize>,
    #[cfg(test)]
    entries_copied: AtomicU64,
    #[cfg(test)]
    bucket_writes: AtomicU64,
    #[cfg(test)]
    directory_resizes: AtomicU64,
}

// Compile-time layout proofs pinning cache-line isolation and single-cache-line
// bucket sizing (#19783).
const _: () = {
    assert!(std::mem::align_of::<DemuxTable>() >= 64);
    assert!(std::mem::offset_of!(DemuxTable, len) >= 64);
    assert!(std::mem::size_of::<(u32, Arc<WgSession>)>() == 16);
    assert!(std::mem::size_of::<DemuxBucket>() <= 48);
};

impl DemuxTable {
    pub(in crate::afxdp::wg) fn new() -> Self {
        let seed = random_seed();
        Self {
            dir: CachePadded(ArcSwap::from_pointee(DemuxDirectory::empty(
                MIN_SHARDS, seed,
            ))),
            len: CachePadded(AtomicUsize::new(0)),
            #[cfg(test)]
            entries_copied: AtomicU64::new(0),
            #[cfg(test)]
            bucket_writes: AtomicU64::new(0),
            #[cfg(test)]
            directory_resizes: AtomicU64::new(0),
        }
    }

    /// Load a borrowed guard to the current shard directory (zero locks, zero
    /// per-packet `Arc` refcount increments). Prefer this for burst-amortized
    /// lookups (`try_decap_batch_into`, multi-candidate index probing).
    #[inline]
    pub(in crate::afxdp::wg) fn load_dir(&self) -> arc_swap::Guard<Arc<DemuxDirectory>> {
        self.dir.0.load()
    }

    /// Load a borrowed guard to the single shard bucket owning `local_index`
    /// and immediately release the `DemuxDirectory` guard before AEAD.
    #[inline]
    pub(in crate::afxdp::wg) fn load_bucket(&self, local_index: u32) -> BucketGuard {
        self.dir.0.load().load_bucket(local_index)
    }

    /// Lock-free point check for whether `local_index` is registered.
    #[inline]
    pub(in crate::afxdp::wg) fn contains_key(&self, local_index: u32) -> bool {
        self.load_bucket(local_index).get(local_index).is_some()
    }

    /// Insert or replace `(local_index, session)`. Caller MUST hold
    /// `WgEngine::reconcile_lock`.
    pub(in crate::afxdp::wg) fn insert_locked(&self, local_index: u32, session: Arc<WgSession>) {
        let dir = self.dir.0.load();
        let shard_idx = dir.shard_index(local_index);
        let old_guard = dir.shards[shard_idx].load();

        // Check whether `local_index` already exists in this shard (replacement).
        if let Some(old_bucket) = old_guard.as_ref() {
            let old_slice = old_bucket.as_slice();
            if let Some(pos) = old_slice.iter().position(|(k, _)| *k == local_index) {
                let replacement = match old_bucket.as_ref() {
                    DemuxBucket::One(_) => Arc::new(DemuxBucket::One((local_index, session))),
                    DemuxBucket::Two([a, b]) => {
                        if pos == 0 {
                            Arc::new(DemuxBucket::Two([(local_index, session), b.clone()]))
                        } else {
                            Arc::new(DemuxBucket::Two([a.clone(), (local_index, session)]))
                        }
                    }
                    DemuxBucket::Many(entries) => {
                        let mut next: Vec<(u32, Arc<WgSession>)> =
                            Vec::with_capacity(entries.len());
                        for (i, (k, v)) in entries.iter().enumerate() {
                            if i == pos {
                                next.push((local_index, session.clone()));
                            } else {
                                next.push((*k, v.clone()));
                            }
                        }
                        Arc::new(DemuxBucket::Many(next.into_boxed_slice()))
                    }
                };
                #[cfg(test)]
                self.record_bucket_write(old_slice.len().saturating_sub(1));
                dir.shards[shard_idx].store(Some(replacement));
                return;
            }
        }

        let new_len = self.len.0.load(Ordering::Relaxed) + 1;
        if new_len > dir.shards.len() {
            let next_shards = (dir.shards.len() * 2).max(MIN_SHARDS);
            let (new_dir, copied) =
                Self::rebuild_directory(&dir, next_shards, Some((local_index, session)), |_| false);
            #[cfg(test)]
            self.record_resize(copied);
            #[cfg(not(test))]
            let _ = copied;
            self.dir.0.store(Arc::new(new_dir));
            self.len.0.store(new_len, Ordering::Relaxed);
            return;
        }

        let (new_bucket, copied) = match old_guard.as_ref().map(Arc::as_ref) {
            None => (Arc::new(DemuxBucket::One((local_index, session))), 0),
            Some(DemuxBucket::One(a)) => (
                Arc::new(DemuxBucket::Two([a.clone(), (local_index, session)])),
                1,
            ),
            Some(DemuxBucket::Two([a, b])) => (
                Arc::new(DemuxBucket::Many(
                    vec![a.clone(), b.clone(), (local_index, session)].into_boxed_slice(),
                )),
                2,
            ),
            Some(DemuxBucket::Many(entries)) => {
                let mut next: Vec<(u32, Arc<WgSession>)> = Vec::with_capacity(entries.len() + 1);
                for (k, v) in entries.iter() {
                    next.push((*k, v.clone()));
                }
                next.push((local_index, session));
                (
                    Arc::new(DemuxBucket::Many(next.into_boxed_slice())),
                    entries.len(),
                )
            }
        };
        #[cfg(test)]
        self.record_bucket_write(copied);
        #[cfg(not(test))]
        let _ = copied;
        dir.shards[shard_idx].store(Some(new_bucket));
        self.len.0.store(new_len, Ordering::Relaxed);
    }

    /// Remove a single `local_index`. Returns `true` if an entry was removed.
    /// Caller MUST hold `WgEngine::reconcile_lock`.
    pub(in crate::afxdp::wg) fn remove_locked(&self, local_index: u32) -> bool {
        let dir = self.dir.0.load();
        let shard_idx = dir.shard_index(local_index);
        let old_guard = dir.shards[shard_idx].load();
        let Some(old_bucket) = old_guard.as_ref() else {
            return false;
        };
        let old_slice = old_bucket.as_slice();
        if !old_slice.iter().any(|(k, _)| *k == local_index) {
            return false;
        }
        let new_len = self.len.0.load(Ordering::Relaxed).saturating_sub(1);
        if dir.shards.len() > MIN_SHARDS && new_len.saturating_mul(8) <= dir.shards.len() {
            let next_shards = (dir.shards.len() / 2).max(MIN_SHARDS);
            let (new_dir, copied) = if new_len == 0 {
                (DemuxDirectory::empty(MIN_SHARDS, dir.seed), 0)
            } else {
                Self::rebuild_directory(&dir, next_shards, None, |k| k == local_index)
            };
            #[cfg(test)]
            self.record_resize(copied);
            #[cfg(not(test))]
            let _ = copied;
            self.dir.0.store(Arc::new(new_dir));
            self.len.0.store(new_len, Ordering::Relaxed);
            return true;
        }

        match old_bucket.as_ref() {
            DemuxBucket::One(_) => {
                #[cfg(test)]
                self.record_bucket_write(0);
                dir.shards[shard_idx].store(None);
            }
            DemuxBucket::Two([a, b]) => {
                let survivor = if a.0 == local_index {
                    b.clone()
                } else {
                    a.clone()
                };
                #[cfg(test)]
                self.record_bucket_write(1);
                dir.shards[shard_idx].store(Some(Arc::new(DemuxBucket::One(survivor))));
            }
            DemuxBucket::Many(entries) => {
                let mut kept: Vec<(u32, Arc<WgSession>)> =
                    Vec::with_capacity(entries.len().saturating_sub(1));
                for (k, v) in entries.iter() {
                    if *k != local_index {
                        kept.push((*k, v.clone()));
                    }
                }
                let copied = kept.len();
                #[cfg(test)]
                self.record_bucket_write(copied);
                #[cfg(not(test))]
                let _ = copied;
                dir.shards[shard_idx].store(DemuxBucket::from_vec(kept));
            }
        }
        self.len.0.store(new_len, Ordering::Relaxed);
        true
    }

    /// Remove a batch of `local_index` entries, avoiding heap allocation on
    /// 0- and 1-item evictions, touching each affected shard at most once, and
    /// shrinking directly into a fresh directory without mutating the old
    /// directory when the hysteresis floor is crossed. Caller MUST hold
    /// `WgEngine::reconcile_lock`.
    pub(in crate::afxdp::wg) fn remove_batch_locked<I>(&self, indices: I) -> usize
    where
        I: IntoIterator<Item = u32>,
    {
        let mut iter = indices.into_iter();
        let Some(first) = iter.next() else {
            return 0;
        };
        let Some(second) = iter.next() else {
            return usize::from(self.remove_locked(first));
        };

        let dir = self.dir.0.load();
        let (lower, _) = iter.size_hint();
        let mut grouped: Vec<(usize, u32)> = Vec::with_capacity(lower.saturating_add(2));
        grouped.push((dir.shard_index(first), first));
        grouped.push((dir.shard_index(second), second));
        for k in iter {
            grouped.push((dir.shard_index(k), k));
        }
        grouped.sort_unstable();
        grouped.dedup();

        // Read-only pass to count exact matches before deciding whether to
        // shrink directly (keeping `dir` strictly immutable on resize).
        let mut matched_total = 0usize;
        let mut run_start = 0usize;
        while run_start < grouped.len() {
            let shard_idx = grouped[run_start].0;
            let mut run_end = run_start + 1;
            while run_end < grouped.len() && grouped[run_end].0 == shard_idx {
                run_end += 1;
            }
            let run = &grouped[run_start..run_end];
            run_start = run_end;

            let old_guard = dir.shards[shard_idx].load();
            if let Some(old_bucket) = old_guard.as_ref() {
                for (k, _) in old_bucket.as_slice().iter() {
                    if run.binary_search_by_key(k, |&(_, rk)| rk).is_ok() {
                        matched_total += 1;
                    }
                }
            }
        }
        if matched_total == 0 {
            return 0;
        }

        let new_len = self
            .len
            .0
            .load(Ordering::Relaxed)
            .saturating_sub(matched_total);
        if dir.shards.len() > MIN_SHARDS && new_len.saturating_mul(8) <= dir.shards.len() {
            let (new_dir, copied) = if new_len == 0 {
                (DemuxDirectory::empty(MIN_SHARDS, dir.seed), 0)
            } else {
                let target_shards = new_len
                    .saturating_mul(2)
                    .next_power_of_two()
                    .max(MIN_SHARDS)
                    .min(dir.shards.len() / 2);
                Self::rebuild_directory(&dir, target_shards, None, |k| {
                    let s = dir.shard_index(k);
                    grouped.binary_search(&(s, k)).is_ok()
                })
            };
            #[cfg(test)]
            self.record_resize(copied);
            #[cfg(not(test))]
            let _ = copied;
            self.dir.0.store(Arc::new(new_dir));
            self.len.0.store(new_len, Ordering::Relaxed);
            return matched_total;
        }

        // Steady-state non-shrinking batch removal: update each affected shard
        // at most once.
        let mut run_start = 0usize;
        while run_start < grouped.len() {
            let shard_idx = grouped[run_start].0;
            let mut run_end = run_start + 1;
            while run_end < grouped.len() && grouped[run_end].0 == shard_idx {
                run_end += 1;
            }
            let run = &grouped[run_start..run_end];
            run_start = run_end;

            let old_guard = dir.shards[shard_idx].load();
            let Some(old_bucket) = old_guard.as_ref() else {
                continue;
            };
            let old_slice = old_bucket.as_slice();
            let matches_any = old_slice
                .iter()
                .any(|(k, _)| run.binary_search_by_key(k, |&(_, rk)| rk).is_ok());
            if !matches_any {
                continue;
            }
            let mut kept: Vec<(u32, Arc<WgSession>)> = Vec::with_capacity(old_slice.len());
            for (k, v) in old_slice.iter() {
                if run.binary_search_by_key(k, |&(_, rk)| rk).is_err() {
                    kept.push((*k, v.clone()));
                }
            }
            let copied = kept.len();
            #[cfg(test)]
            self.record_bucket_write(copied);
            #[cfg(not(test))]
            let _ = copied;
            dir.shards[shard_idx].store(DemuxBucket::from_vec(kept));
        }

        self.len.0.store(new_len, Ordering::Relaxed);
        matched_total
    }

    /// Build a fresh `DemuxDirectory` of width `next_shards` from `old_dir`
    /// without mutating `old_dir`. Optionally includes one extra entry
    /// (`extra`) and omits any key for which `skip(k)` returns `true`.
    /// Returns `(new_dir, existing_entries_copied)`.
    fn rebuild_directory<F>(
        old_dir: &DemuxDirectory,
        next_shards: usize,
        extra: Option<(u32, Arc<WgSession>)>,
        skip: F,
    ) -> (DemuxDirectory, usize)
    where
        F: Fn(u32) -> bool,
    {
        debug_assert!(next_shards.is_power_of_two() && next_shards >= MIN_SHARDS);
        let next_mask = next_shards - 1;
        let seed = old_dir.seed;
        let mut buckets: Vec<Vec<(u32, Arc<WgSession>)>> =
            (0..next_shards).map(|_| Vec::new()).collect();
        let mut copied = 0usize;

        for shard in old_dir.shards.iter() {
            let guard = shard.load();
            if let Some(bucket) = guard.as_ref() {
                for (k, v) in bucket.as_slice().iter() {
                    if skip(*k) {
                        continue;
                    }
                    let dst = mix32(*k ^ seed) & next_mask;
                    buckets[dst].push((*k, v.clone()));
                    copied += 1;
                }
            }
        }
        if let Some((k, v)) = extra {
            let dst = mix32(k ^ seed) & next_mask;
            buckets[dst].push((k, v));
        }

        let shards: Vec<ArcSwapOption<DemuxBucket>> = buckets
            .into_iter()
            .map(|entries| match DemuxBucket::from_vec(entries) {
                None => ArcSwapOption::empty(),
                Some(bucket) => ArcSwapOption::from(Some(bucket)),
            })
            .collect();

        (
            DemuxDirectory {
                mask: next_mask,
                seed,
                shards: shards.into_boxed_slice(),
            },
            copied,
        )
    }

    #[cfg(test)]
    fn record_bucket_write(&self, copied: usize) {
        self.bucket_writes.fetch_add(1, Ordering::Relaxed);
        self.entries_copied
            .fetch_add(copied as u64, Ordering::Relaxed);
    }

    #[cfg(test)]
    fn record_resize(&self, copied: usize) {
        self.directory_resizes.fetch_add(1, Ordering::Relaxed);
        self.bucket_writes.fetch_add(1, Ordering::Relaxed);
        self.entries_copied
            .fetch_add(copied as u64, Ordering::Relaxed);
    }

    /// Test-only materialized snapshot matching the historical `FxHashMap`
    /// test assertions without exposing full-map clones to production paths.
    #[cfg(test)]
    pub(in crate::afxdp::wg) fn load(&self) -> FxHashMap<u32, Arc<WgSession>> {
        let dir = self.dir.0.load();
        let mut out = FxHashMap::default();
        for shard in dir.shards.iter() {
            let guard = shard.load();
            if let Some(bucket) = guard.as_ref() {
                for (k, v) in bucket.as_slice().iter() {
                    out.insert(*k, v.clone());
                }
            }
        }
        out
    }

    #[cfg(test)]
    pub(in crate::afxdp::wg) fn stats_for_test(&self) -> (u64, u64, u64, usize) {
        (
            self.entries_copied.load(Ordering::Relaxed),
            self.bucket_writes.load(Ordering::Relaxed),
            self.directory_resizes.load(Ordering::Relaxed),
            self.dir.0.load().shards.len(),
        )
    }

    #[cfg(test)]
    pub(in crate::afxdp::wg) fn reset_stats_for_test(&self) {
        self.entries_copied.store(0, Ordering::Relaxed);
        self.bucket_writes.store(0, Ordering::Relaxed);
        self.directory_resizes.store(0, Ordering::Relaxed);
    }
}
