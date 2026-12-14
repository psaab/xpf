//! Lock-free dynamically sharded WireGuard session demultiplexing table (#19783).
//!
//! Replaces the single monolithic `ArcSwap<FxHashMap<u32, Arc<WgSession>>>`
//! whose copy-on-write updates cloned the entire receiver-index table on every
//! handshake installation and slot eviction (O(P^2) entry copies during fleet
//! convergence and O(P) per rekey rotation).
//!
//! ## Architecture & HPC Invariants
//! - **Hot-path reads (`load_dir` + `load_bucket` + `get`)**: wait-free /
//!   lock-free `ArcSwap` + `ArcSwapOption` guard loads. Zero `Mutex`/`RwLock`,
//!   zero heap allocations, and zero per-packet `Arc` refcount bounces.
//!   Under the 1.0 load-factor bound, populated buckets typically hold 1–2
//!   `(u32, Arc<WgSession>)` pairs (16–32 bytes = single L1 cache line),
//!   avoiding hash-table probe overhead on the RX fast path.
//! - **Slow-path writes (serialized under `WgEngine::reconcile_lock`)**:
//!   - Steady-state insert / remove touches ONLY the affected shard bucket
//!     (O(1) expected entry copies).
//!   - Dynamic power-of-two directory growth (doubling when `len > shards`)
//!     and hysteresis shrinking (halving when `len * 8 <= shards`) yield
//!     O(1) amortized entry copies across arbitrary fleet sizes (O(P) total
//!     for P-peer convergence, never O(P^2)).
//!   - Resizing constructs a brand-new `DemuxDirectory` without mutating the
//!     superseded directory, so concurrent readers holding a guard on the old
//!     directory observe a complete, consistent pre-resize snapshot.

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

/// Immutable per-shard bucket stored behind `ArcSwapOption`.
pub(in crate::afxdp::wg) struct DemuxBucket {
    entries: Box<[(u32, Arc<WgSession>)]>,
}

/// Borrowed guard over a single shard bucket. Holds zero locks and performs
/// zero `Arc` refcount increments on the `arc-swap` fast path.
pub(in crate::afxdp::wg) struct BucketGuard {
    guard: arc_swap::Guard<Option<Arc<DemuxBucket>>>,
}

impl BucketGuard {
    #[inline]
    pub(in crate::afxdp::wg) fn get(&self, local_index: u32) -> Option<&Arc<WgSession>> {
        let bucket = self.guard.as_ref()?;
        for (k, v) in bucket.entries.iter() {
            if *k == local_index {
                return Some(v);
            }
        }
        None
    }
}

/// Power-of-two array of lock-free `ArcSwapOption<DemuxBucket>` shards.
pub(in crate::afxdp::wg) struct DemuxDirectory {
    mask: usize,
    shards: Box<[ArcSwapOption<DemuxBucket>]>,
}

impl DemuxDirectory {
    fn empty(num_shards: usize) -> Self {
        debug_assert!(num_shards.is_power_of_two() && num_shards >= MIN_SHARDS);
        let mut shards = Vec::with_capacity(num_shards);
        for _ in 0..num_shards {
            shards.push(ArcSwapOption::empty());
        }
        Self {
            mask: num_shards - 1,
            shards: shards.into_boxed_slice(),
        }
    }

    #[inline]
    fn shard_index(&self, local_index: u32) -> usize {
        mix32(local_index) & self.mask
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
pub(in crate::afxdp::wg) struct DemuxTable {
    dir: ArcSwap<DemuxDirectory>,
    len: AtomicUsize,
    #[cfg(test)]
    entries_copied: AtomicU64,
    #[cfg(test)]
    bucket_writes: AtomicU64,
    #[cfg(test)]
    directory_resizes: AtomicU64,
}

impl DemuxTable {
    pub(in crate::afxdp::wg) fn new() -> Self {
        Self {
            dir: ArcSwap::from_pointee(DemuxDirectory::empty(MIN_SHARDS)),
            len: AtomicUsize::new(0),
            #[cfg(test)]
            entries_copied: AtomicU64::new(0),
            #[cfg(test)]
            bucket_writes: AtomicU64::new(0),
            #[cfg(test)]
            directory_resizes: AtomicU64::new(0),
        }
    }

    /// Load a borrowed guard to the current shard directory (zero locks, zero
    /// per-packet `Arc` refcount increments).
    #[inline]
    pub(in crate::afxdp::wg) fn load_dir(&self) -> arc_swap::Guard<Arc<DemuxDirectory>> {
        self.dir.load()
    }

    /// Lock-free point check for whether `local_index` is registered.
    #[inline]
    pub(in crate::afxdp::wg) fn contains_key(&self, local_index: u32) -> bool {
        self.dir.load().contains_key(local_index)
    }

    /// Insert or replace `(local_index, session)`. Caller MUST hold
    /// `WgEngine::reconcile_lock`.
    pub(in crate::afxdp::wg) fn insert_locked(&self, local_index: u32, session: Arc<WgSession>) {
        let dir = self.dir.load();
        let shard_idx = dir.shard_index(local_index);
        let old_guard = dir.shards[shard_idx].load();

        // Check whether `local_index` already exists in this shard (replacement).
        if let Some(old_bucket) = old_guard.as_ref() {
            if let Some(pos) = old_bucket
                .entries
                .iter()
                .position(|(k, _)| *k == local_index)
            {
                let mut entries: Vec<(u32, Arc<WgSession>)> =
                    Vec::with_capacity(old_bucket.entries.len());
                for (i, (k, v)) in old_bucket.entries.iter().enumerate() {
                    if i == pos {
                        entries.push((local_index, session.clone()));
                    } else {
                        entries.push((*k, v.clone()));
                    }
                }
                #[cfg(test)]
                self.record_bucket_write(old_bucket.entries.len().saturating_sub(1));
                dir.shards[shard_idx].store(Some(Arc::new(DemuxBucket {
                    entries: entries.into_boxed_slice(),
                })));
                return;
            }
        }

        let new_len = self.len.load(Ordering::Relaxed) + 1;
        if new_len > dir.shards.len() {
            let next_shards = (dir.shards.len() * 2).max(MIN_SHARDS);
            let (new_dir, copied) =
                Self::rebuild_directory(&dir, next_shards, Some((local_index, session)), None);
            #[cfg(test)]
            self.record_resize(copied);
            #[cfg(not(test))]
            let _ = copied;
            self.dir.store(Arc::new(new_dir));
            self.len.store(new_len, Ordering::Relaxed);
            return;
        }

        let old_len = old_guard.as_ref().map_or(0, |b| b.entries.len());
        let mut entries: Vec<(u32, Arc<WgSession>)> = Vec::with_capacity(old_len + 1);
        if let Some(old_bucket) = old_guard.as_ref() {
            for (k, v) in old_bucket.entries.iter() {
                entries.push((*k, v.clone()));
            }
        }
        entries.push((local_index, session));
        #[cfg(test)]
        self.record_bucket_write(old_len);
        dir.shards[shard_idx].store(Some(Arc::new(DemuxBucket {
            entries: entries.into_boxed_slice(),
        })));
        self.len.store(new_len, Ordering::Relaxed);
    }

    /// Remove a single `local_index`. Returns `true` if an entry was removed.
    /// Caller MUST hold `WgEngine::reconcile_lock`.
    pub(in crate::afxdp::wg) fn remove_locked(&self, local_index: u32) -> bool {
        let dir = self.dir.load();
        let shard_idx = dir.shard_index(local_index);
        let old_guard = dir.shards[shard_idx].load();
        let Some(old_bucket) = old_guard.as_ref() else {
            return false;
        };
        if !old_bucket.entries.iter().any(|(k, _)| *k == local_index) {
            return false;
        }
        let new_len = self.len.load(Ordering::Relaxed).saturating_sub(1);
        if dir.shards.len() > MIN_SHARDS && new_len.saturating_mul(8) <= dir.shards.len() {
            let next_shards = (dir.shards.len() / 2).max(MIN_SHARDS);
            let (new_dir, copied) =
                Self::rebuild_directory(&dir, next_shards, None, Some(local_index));
            #[cfg(test)]
            self.record_resize(copied);
            #[cfg(not(test))]
            let _ = copied;
            self.dir.store(Arc::new(new_dir));
            self.len.store(new_len, Ordering::Relaxed);
            return true;
        }

        if old_bucket.entries.len() == 1 {
            #[cfg(test)]
            self.record_bucket_write(0);
            dir.shards[shard_idx].store(None);
        } else {
            let mut kept: Vec<(u32, Arc<WgSession>)> =
                Vec::with_capacity(old_bucket.entries.len() - 1);
            for (k, v) in old_bucket.entries.iter() {
                if *k != local_index {
                    kept.push((*k, v.clone()));
                }
            }
            #[cfg(test)]
            self.record_bucket_write(kept.len());
            dir.shards[shard_idx].store(Some(Arc::new(DemuxBucket {
                entries: kept.into_boxed_slice(),
            })));
        }
        self.len.store(new_len, Ordering::Relaxed);
        true
    }

    /// Remove a batch of `local_index` entries, touching each affected shard at
    /// most once and shrinking at most once at the end. Caller MUST hold
    /// `WgEngine::reconcile_lock`.
    pub(in crate::afxdp::wg) fn remove_batch_locked<I>(&self, indices: I) -> usize
    where
        I: IntoIterator<Item = u32>,
    {
        let mut raw: Vec<u32> = indices.into_iter().collect();
        if raw.is_empty() {
            return 0;
        }
        if raw.len() == 1 {
            return usize::from(self.remove_locked(raw[0]));
        }

        let dir = self.dir.load();
        let mut grouped: Vec<(usize, u32)> =
            raw.drain(..).map(|k| (dir.shard_index(k), k)).collect();
        grouped.sort_unstable();
        grouped.dedup();

        let mut removed_total = 0usize;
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
            let matches_any = old_bucket
                .entries
                .iter()
                .any(|(k, _)| run.binary_search_by_key(k, |&(_, rk)| rk).is_ok());
            if !matches_any {
                continue;
            }
            let mut kept: Vec<(u32, Arc<WgSession>)> = Vec::with_capacity(old_bucket.entries.len());
            let mut shard_removed = 0usize;
            for (k, v) in old_bucket.entries.iter() {
                if run.binary_search_by_key(k, |&(_, rk)| rk).is_ok() {
                    shard_removed += 1;
                } else {
                    kept.push((*k, v.clone()));
                }
            }
            removed_total += shard_removed;
            if kept.is_empty() {
                #[cfg(test)]
                self.record_bucket_write(0);
                dir.shards[shard_idx].store(None);
            } else {
                #[cfg(test)]
                self.record_bucket_write(kept.len());
                dir.shards[shard_idx].store(Some(Arc::new(DemuxBucket {
                    entries: kept.into_boxed_slice(),
                })));
            }
        }

        if removed_total == 0 {
            return 0;
        }
        let new_len = self
            .len
            .load(Ordering::Relaxed)
            .saturating_sub(removed_total);
        self.len.store(new_len, Ordering::Relaxed);

        if dir.shards.len() > MIN_SHARDS && new_len.saturating_mul(8) <= dir.shards.len() {
            let target_shards = new_len
                .saturating_mul(2)
                .next_power_of_two()
                .max(MIN_SHARDS)
                .min(dir.shards.len() / 2);
            let (new_dir, copied) = Self::rebuild_directory(&dir, target_shards, None, None);
            #[cfg(test)]
            self.record_resize(copied);
            #[cfg(not(test))]
            let _ = copied;
            self.dir.store(Arc::new(new_dir));
        }

        removed_total
    }

    /// Build a fresh `DemuxDirectory` of width `next_shards` from `old_dir`
    /// without mutating `old_dir`. Optionally includes one extra entry
    /// (`extra`) or omits one removed key (`skip_key`). Returns `(new_dir,
    /// existing_entries_copied)`.
    fn rebuild_directory(
        old_dir: &DemuxDirectory,
        next_shards: usize,
        extra: Option<(u32, Arc<WgSession>)>,
        skip_key: Option<u32>,
    ) -> (DemuxDirectory, usize) {
        debug_assert!(next_shards.is_power_of_two() && next_shards >= MIN_SHARDS);
        let next_mask = next_shards - 1;
        let mut buckets: Vec<Vec<(u32, Arc<WgSession>)>> =
            (0..next_shards).map(|_| Vec::new()).collect();
        let mut copied = 0usize;

        for shard in old_dir.shards.iter() {
            let guard = shard.load();
            if let Some(bucket) = guard.as_ref() {
                for (k, v) in bucket.entries.iter() {
                    if skip_key == Some(*k) {
                        continue;
                    }
                    let dst = mix32(*k) & next_mask;
                    buckets[dst].push((*k, v.clone()));
                    copied += 1;
                }
            }
        }
        if let Some((k, v)) = extra {
            let dst = mix32(k) & next_mask;
            buckets[dst].push((k, v));
        }

        let shards: Vec<ArcSwapOption<DemuxBucket>> = buckets
            .into_iter()
            .map(|entries| {
                if entries.is_empty() {
                    ArcSwapOption::empty()
                } else {
                    ArcSwapOption::from(Some(Arc::new(DemuxBucket {
                        entries: entries.into_boxed_slice(),
                    })))
                }
            })
            .collect();

        (
            DemuxDirectory {
                mask: next_mask,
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
        let dir = self.dir.load();
        let mut out = FxHashMap::default();
        for shard in dir.shards.iter() {
            let guard = shard.load();
            if let Some(bucket) = guard.as_ref() {
                for (k, v) in bucket.entries.iter() {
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
            self.dir.load().shards.len(),
        )
    }

    #[cfg(test)]
    pub(in crate::afxdp::wg) fn reset_stats_for_test(&self) {
        self.entries_copied.store(0, Ordering::Relaxed);
        self.bucket_writes.store(0, Ordering::Relaxed);
        self.directory_resizes.store(0, Ordering::Relaxed);
    }
}
