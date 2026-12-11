//! Cache-line-padded epoch-gated `ArcSwap` and per-worker padded atomics.
//!
//! Eliminates per-iteration `ArcSwap::load()` hazard-slot writes (which bounce
//! cache lines and execute atomic/fence work ~112M/s across 10 workers) by
//! pairing `ArcSwap<T>` with a monotonically increasing `CachePaddedAtomicU64`
//! epoch counter on a separate 64-byte cache line.
//!
//! # Ordering invariant
//!
//! - Writer (`store`): stores the new `Arc<T>` into `inner`, then bumps `epoch`
//!   with `Ordering::Release`.
//! - Reader (`epoch` / `load_if_epoch_changed` / `load_initial`): loads `epoch`
//!   with `Ordering::Acquire` (plain L1 `MOV` on x86_64, zero `LOCK`/`MFENCE`,
//!   zero MESI write). Only when `cur_epoch != *last_epoch` does the reader
//!   update `*last_epoch = cur_epoch` and load `inner`.
//!
//! Reading `epoch` *before* loading `inner` guarantees a concurrent publish
//! cannot be missed: if `store` finishes `inner.store` before the reader's
//! `load_full`, the reader either already observed the bumped epoch (seeing the
//! new value) or observed the old epoch (triggering one harmless reload on the
//! next poll once the Release bump becomes visible).

use arc_swap::ArcSwap;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// Single `AtomicU64` isolated to its own 64-byte cache line to eliminate
/// false sharing across worker cores.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct CachePaddedAtomicU64(pub(crate) AtomicU64);

impl CachePaddedAtomicU64 {
    #[inline]
    pub(crate) const fn new(val: u64) -> Self {
        Self(AtomicU64::new(val))
    }

    #[inline(always)]
    pub(crate) fn load(&self, order: Ordering) -> u64 {
        self.0.load(order)
    }

    #[inline(always)]
    pub(crate) fn store(&self, val: u64, order: Ordering) {
        self.0.store(val, order);
    }

    #[inline(always)]
    pub(crate) fn fetch_add(&self, val: u64, order: Ordering) -> u64 {
        self.0.fetch_add(val, order)
    }
}

impl Deref for CachePaddedAtomicU64 {
    type Target = AtomicU64;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Single `AtomicUsize` isolated to its own 64-byte cache line to eliminate
/// false sharing across worker cores.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct CachePaddedAtomicUsize(pub(crate) AtomicUsize);

impl CachePaddedAtomicUsize {
    #[inline]
    pub(crate) const fn new(val: usize) -> Self {
        Self(AtomicUsize::new(val))
    }

    #[inline(always)]
    pub(crate) fn load(&self, order: Ordering) -> usize {
        self.0.load(order)
    }

    #[inline(always)]
    pub(crate) fn fetch_sub(&self, val: usize, order: Ordering) -> usize {
        self.0.fetch_sub(val, order)
    }

    #[inline(always)]
    pub(crate) fn compare_exchange_weak(
        &self,
        current: usize,
        new: usize,
        success: Ordering,
        failure: Ordering,
    ) -> Result<usize, usize> {
        self.0.compare_exchange_weak(current, new, success, failure)
    }
}

impl Deref for CachePaddedAtomicUsize {
    type Target = AtomicUsize;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Single `AtomicBool` isolated to its own 64-byte cache line to eliminate
/// false sharing across worker cores.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct CachePaddedAtomicBool(pub(crate) AtomicBool);

impl CachePaddedAtomicBool {
    #[inline]
    pub(crate) const fn new(val: bool) -> Self {
        Self(AtomicBool::new(val))
    }

    #[inline(always)]
    pub(crate) fn load(&self, order: Ordering) -> bool {
        self.0.load(order)
    }

    #[inline(always)]
    pub(crate) fn store(&self, val: bool, order: Ordering) {
        self.0.store(val, order);
    }

    #[inline(always)]
    pub(crate) fn swap(&self, val: bool, order: Ordering) -> bool {
        self.0.swap(val, order)
    }
}

impl Deref for CachePaddedAtomicBool {
    type Target = AtomicBool;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Cache-line-padded `ArcSwap<T>` paired with a Release/Acquire epoch counter
/// on its own 64-byte cache line so hot-path readers check one L1-shared `u64`
/// load instead of touching `ArcSwap` hazard pointers on every tick.
#[repr(C, align(64))]
pub(crate) struct EpochArcSwap<T> {
    inner: ArcSwap<T>,
    epoch: CachePaddedAtomicU64,
}

const _: () = assert!(std::mem::align_of::<CachePaddedAtomicU64>() == 64);
const _: () = assert!(std::mem::size_of::<CachePaddedAtomicU64>() == 64);
const _: () = assert!(std::mem::align_of::<CachePaddedAtomicUsize>() == 64);
const _: () = assert!(std::mem::size_of::<CachePaddedAtomicUsize>() == 64);
const _: () = assert!(std::mem::align_of::<CachePaddedAtomicBool>() == 64);
const _: () = assert!(std::mem::size_of::<CachePaddedAtomicBool>() == 64);
const _: () = assert!(std::mem::align_of::<EpochArcSwap<u64>>() == 64);
const _: () = assert!(std::mem::offset_of!(EpochArcSwap<u64>, epoch) >= 64);

impl<T> EpochArcSwap<T> {
    #[allow(dead_code)]
    pub(crate) fn new(val: Arc<T>) -> Self {
        Self {
            inner: ArcSwap::new(val),
            epoch: CachePaddedAtomicU64::new(1),
        }
    }

    pub(crate) fn from_pointee(val: T) -> Self {
        Self {
            inner: ArcSwap::from_pointee(val),
            epoch: CachePaddedAtomicU64::new(1),
        }
    }

    /// Publish a new value and advance the epoch with Release semantics.
    #[inline]
    pub(crate) fn store(&self, val: Arc<T>) {
        self.inner.store(val);
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// Read the current publish epoch with Acquire semantics (plain L1 `MOV`
    /// on x86_64, zero `LOCK`/`MFENCE`, zero cache-line write).
    #[inline(always)]
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Initial seed load: reads `epoch` BEFORE `load_full` so a concurrent
    /// publish cannot be silently missed on the next `load_if_epoch_changed`.
    #[inline]
    pub(crate) fn load_initial(&self) -> (Arc<T>, u64) {
        let epoch = self.epoch();
        let val = self.inner.load_full();
        (val, epoch)
    }

    /// Fast-path epoch-gated load: returns `None` with zero `ArcSwap` traffic
    /// when `self.epoch() == *last_epoch`; otherwise updates `*last_epoch` and
    /// returns the newly published `Arc<T>`.
    #[inline(always)]
    pub(crate) fn load_if_epoch_changed(&self, last_epoch: &mut u64) -> Option<Arc<T>> {
        let cur = self.epoch();
        if cur == *last_epoch {
            return None;
        }
        *last_epoch = cur;
        Some(self.inner.load_full())
    }

    /// Direct `ArcSwap::load` compatibility accessor for cold/control callers.
    #[inline]
    pub(crate) fn load(&self) -> arc_swap::Guard<Arc<T>> {
        self.inner.load()
    }

    /// Direct `ArcSwap::load_full` compatibility accessor for cold/control callers.
    #[inline]
    pub(crate) fn load_full(&self) -> Arc<T> {
        self.inner.load_full()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_arc_swap_gates_loads_and_observes_every_store() {
        let shared = EpochArcSwap::from_pointee(10u64);
        assert_eq!(shared.epoch(), 1);

        let (initial, mut epoch) = shared.load_initial();
        assert_eq!(*initial, 10);
        assert_eq!(epoch, 1);

        // Steady-state check: epoch unchanged -> None without touching ArcSwap.
        assert!(shared.load_if_epoch_changed(&mut epoch).is_none());
        assert_eq!(epoch, 1);

        // Publish a new value -> epoch bumps to 2 and reader sees the new Arc.
        shared.store(Arc::new(42));
        assert_eq!(shared.epoch(), 2);
        let updated = shared
            .load_if_epoch_changed(&mut epoch)
            .expect("epoch change must reload");
        assert_eq!(*updated, 42);
        assert_eq!(epoch, 2);

        // Subsequent poll with no new store returns None again.
        assert!(shared.load_if_epoch_changed(&mut epoch).is_none());

        // Multiple stores between polls advance epoch to latest and load latest.
        shared.store(Arc::new(100));
        shared.store(Arc::new(200));
        assert_eq!(shared.epoch(), 4);
        let latest = shared
            .load_if_epoch_changed(&mut epoch)
            .expect("batched stores must reload");
        assert_eq!(*latest, 200);
        assert_eq!(epoch, 4);
    }

    #[test]
    fn epoch_arc_swap_and_padded_atomics_are_cache_line_isolated() {
        assert_eq!(std::mem::align_of::<CachePaddedAtomicU64>(), 64);
        assert_eq!(std::mem::size_of::<CachePaddedAtomicU64>(), 64);
        assert_eq!(std::mem::align_of::<CachePaddedAtomicBool>(), 64);
        assert_eq!(std::mem::size_of::<CachePaddedAtomicBool>(), 64);
        assert_eq!(std::mem::align_of::<EpochArcSwap<u64>>(), 64);
        assert!(
            std::mem::offset_of!(EpochArcSwap<u64>, epoch) >= 64,
            "epoch counter must reside on a separate 64-byte cache line from ArcSwap inner"
        );
    }
}
