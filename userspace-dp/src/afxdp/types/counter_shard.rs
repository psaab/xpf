//! Per-worker cache-line-isolated counter shards.
//!
//! Slot `0` is the shared fallback slot used by unassigned threads (main/RPC/unit
//! tests) and any worker with `worker_id >= MAX_DEDICATED_COUNTER_WORKERS`. Slot
//! `0` ALWAYS uses atomic RMW (`fetch_add`).
//!
//! Slots `1..MAX_COUNTER_SHARDS` are strictly single-writer slots mapped 1-to-1
//! to live AF_XDP worker threads (`slot = worker_id + 1`). Workers update their
//! own slot with plain relaxed load + wrapping_add + store (zero `LOCK XADD`,
//! zero cross-core RFOs). Operator `clear`/`reset` updates a separate baseline
//! atomic instead of mutating worker shards, so single-writer worker stores are
//! data-race-free even during concurrent resets.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const MAX_COUNTER_SHARDS: usize = 64;
pub(crate) const MAX_DEDICATED_COUNTER_WORKERS: usize = MAX_COUNTER_SHARDS - 1;

const _: () = assert!(MAX_COUNTER_SHARDS == 64);

thread_local! {
    /// 0 = unassigned/shared fallback (uses `fetch_add`).
    /// 1..MAX_COUNTER_SHARDS = dedicated single-writer worker slot (`worker_id + 1`).
    static WORKER_COUNTER_SLOT: Cell<usize> = const { Cell::new(0) };
}

/// Returns `(slot_index, is_dedicated_single_writer)` for the current thread.
#[inline(always)]
pub(crate) fn current_worker_counter_slot() -> (usize, bool) {
    let slot = WORKER_COUNTER_SLOT.with(Cell::get);
    (slot, slot != 0)
}

/// RAII guard binding the current thread to its dedicated counter shard slot
/// for the lifetime of the worker loop and restoring the prior slot on drop.
pub(crate) struct WorkerCounterSlotGuard {
    prev: usize,
}

impl WorkerCounterSlotGuard {
    #[inline]
    pub(crate) fn enter(worker_id: u32) -> Self {
        let idx = worker_id as usize;
        let next = if idx < MAX_DEDICATED_COUNTER_WORKERS {
            idx + 1
        } else {
            0
        };
        let prev = WORKER_COUNTER_SLOT.with(|cell| cell.replace(next));
        Self { prev }
    }
}

impl Drop for WorkerCounterSlotGuard {
    #[inline]
    fn drop(&mut self) {
        WORKER_COUNTER_SLOT.with(|cell| cell.set(self.prev));
    }
}

/// Add `delta` to `atom` using plain single-writer load+add+store when
/// `single_writer` is true (dedicated worker slot `1..64`), or `fetch_add` on
/// shared fallback slot `0`.
#[inline(always)]
pub(crate) fn add_shard_counter_relaxed(atom: &AtomicU64, delta: u64, single_writer: bool) {
    if single_writer {
        crate::afxdp::add_single_writer_relaxed(atom, delta);
    } else {
        atom.fetch_add(delta, Ordering::Relaxed);
    }
}

/// Allocate a heap-backed `[T; MAX_COUNTER_SHARDS]` without constructing a
/// 4 KiB temporary on the stack.
#[inline]
pub(crate) fn alloc_sharded_array<T: Default>() -> Box<[T; MAX_COUNTER_SHARDS]> {
    let mut v = Vec::with_capacity(MAX_COUNTER_SHARDS);
    v.resize_with(MAX_COUNTER_SHARDS, T::default);
    v.into_boxed_slice()
        .try_into()
        .ok()
        .expect("sharded counter vec length matches MAX_COUNTER_SHARDS")
}

/// Single 64-byte cache line holding one worker shard's monotonic `(packets, bytes)`.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct CachePaddedPacketsBytes {
    pub(crate) packets: AtomicU64,
    pub(crate) bytes: AtomicU64,
}

const _: () = assert!(std::mem::align_of::<CachePaddedPacketsBytes>() == 64);
const _: () = assert!(std::mem::size_of::<CachePaddedPacketsBytes>() == 64);
