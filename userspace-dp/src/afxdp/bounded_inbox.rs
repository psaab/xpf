//! Shared bounded per-worker MPSC inbox (`#17291`, R4-Q10-02).
//!
//! Unifies the three previously hand-written `Mutex<VecDeque<T>>` bounded
//! inboxes across `afxdp`:
//! - [`crate::afxdp::ipsec_inner_queue::IpsecInnerIngressQueue`]
//! - [`crate::afxdp::ipsec_inner_queue::IpsecInnerVerdictQueue`]
//! - [`crate::afxdp::wg_uncovered_forward::WgUncoveredIngressQueue`]
//!
//! Invariants:
//! - Presized `VecDeque::with_capacity(CAP)` — zero hot-path growth up to `CAP`.
//! - Exact atomic `pending_count` maintained under the mutex on every mutation,
//!   so idle worker drain passes check [`Self::has_pending`] with a single
//!   `Acquire` load and take zero mutex locks (`#15151`).
//! - `try_push` never blocks: distinguishes [`Refused::Closed`],
//!   [`Refused::Busy`] (lock contention, never masquerading as `Full`), and
//!   [`Refused::Full`] (genuine depth exhaustion at `CAP`).
//! - Blocking `push` waits out lock contention (`#15150`), refusing only on
//!   `Closed` or genuine `Full`.
//! - `close_and_drain` sets the `closed` fence under the mutex before draining
//!   so no producer can strand an item after retirement.
//! - Unified poison recovery on both `lock` and `try_lock`: recovers the
//!   committed prefix via `PoisonError::into_inner()`, calls `clear_poison()`
//!   while holding the mutex so a poisoned queue never stays permanently
//!   `Busy`, resyncs `pending_count`, and increments the instance's
//!   `&'static AtomicU64` counter once per poison event.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, TryLockError};

/// Why a push to [`BoundedInbox`] was refused, returning the unqueued item to
/// the caller.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum Refused<T> {
    /// Non-blocking `try_push` observed lock contention (`WouldBlock`); the
    /// queue may be empty and callers must not attribute this to capacity
    /// exhaustion.
    Busy(T),
    /// The inbox was genuinely at its hard capacity `CAP`.
    Full(T),
    /// The inbox was permanently retired via [`BoundedInbox::close_and_drain`].
    Closed(T),
}

#[cfg(test)]
impl<T> Refused<T> {
    pub(in crate::afxdp) fn into_inner(self) -> T {
        match self {
            Self::Busy(item) | Self::Full(item) | Self::Closed(item) => item,
        }
    }
}

/// Bounded per-worker MPSC inbox with lock-free idle emptiness gate,
/// retirement fence, and unified single-count poison recovery.
pub(in crate::afxdp) struct BoundedInbox<T, const CAP: usize> {
    pending: Mutex<VecDeque<T>>,
    /// Exact pending depth, updated under `pending` on every mutation.
    pending_count: AtomicUsize,
    /// Permanent retirement fence set under `pending` by `close_and_drain`.
    closed: AtomicBool,
    /// Per-subsystem poison-recovery counter (bumped once per poison event).
    poison_recoveries: &'static AtomicU64,
}

impl<T, const CAP: usize> BoundedInbox<T, CAP> {
    pub(in crate::afxdp) fn new(poison_recoveries: &'static AtomicU64) -> Self {
        Self {
            pending: Mutex::new(VecDeque::with_capacity(CAP)),
            pending_count: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            poison_recoveries,
        }
    }

    #[inline]
    pub(in crate::afxdp) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Lock-free exact pending depth (maintained under the inbox mutex).
    #[inline]
    pub(in crate::afxdp) fn pending_len(&self) -> usize {
        self.pending_count.load(Ordering::Acquire)
    }

    /// Lock-free emptiness gate for idle worker poll passes (`#15151`).
    #[inline]
    pub(in crate::afxdp) fn has_pending(&self) -> bool {
        self.pending_len() != 0
    }

    #[inline]
    fn sync_pending_count(&self, pending: &VecDeque<T>) {
        self.pending_count.store(pending.len(), Ordering::Release);
    }

    #[inline]
    fn lock_recover(&self) -> MutexGuard<'_, VecDeque<T>> {
        match self.pending.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                self.pending.clear_poison();
                self.poison_recoveries.fetch_add(1, Ordering::Relaxed);
                let guard = poisoned.into_inner();
                self.sync_pending_count(&guard);
                guard
            }
        }
    }

    #[inline]
    fn try_lock_recover(&self) -> Option<MutexGuard<'_, VecDeque<T>>> {
        match self.pending.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::WouldBlock) => None,
            Err(TryLockError::Poisoned(poisoned)) => {
                self.pending.clear_poison();
                self.poison_recoveries.fetch_add(1, Ordering::Relaxed);
                let guard = poisoned.into_inner();
                self.sync_pending_count(&guard);
                Some(guard)
            }
        }
    }

    /// Non-blocking push. Never waits on lock contention; distinguishes
    /// `Closed`, `Busy`, and `Full`. Recovers mutex poison instead of turning a
    /// poisoned inbox into permanent `Busy`.
    pub(in crate::afxdp) fn try_push(&self, item: T) -> Result<(), Refused<T>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Refused::Closed(item));
        }
        let Some(mut pending) = self.try_lock_recover() else {
            return Err(Refused::Busy(item));
        };
        // Re-check under the lock: `close_and_drain` sets `closed` before
        // draining under this same mutex, so nothing can strand after drain.
        if self.closed.load(Ordering::Acquire) {
            return Err(Refused::Closed(item));
        }
        if pending.len() >= CAP {
            return Err(Refused::Full(item));
        }
        pending.push_back(item);
        self.sync_pending_count(&pending);
        Ok(())
    }

    /// Blocking push: waits out lock contention (`#15150`) and refuses only on
    /// `Closed` or genuine depth exhaustion (`Full`).
    pub(in crate::afxdp) fn push(&self, item: T) -> Result<(), Refused<T>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Refused::Closed(item));
        }
        let mut pending = self.lock_recover();
        if self.closed.load(Ordering::Acquire) {
            return Err(Refused::Closed(item));
        }
        if pending.len() >= CAP {
            return Err(Refused::Full(item));
        }
        pending.push_back(item);
        self.sync_pending_count(&pending);
        Ok(())
    }

    /// Drain up to `budget` items into `out` (clearing `out` first, preserving
    /// FIFO order). Returns `true` if more items remain queued after this pass.
    ///
    /// Lock-free emptiness gate (`#15151`): an empty inbox returns `false`
    /// without taking the mutex.
    pub(in crate::afxdp) fn drain_into(&self, out: &mut Vec<T>, budget: usize) -> bool {
        out.clear();
        if !self.has_pending() {
            return false;
        }
        let mut pending = self.lock_recover();
        let take = pending.len().min(budget);
        out.extend(pending.drain(..take));
        let more = !pending.is_empty();
        self.sync_pending_count(&pending);
        more
    }

    /// Append up to `budget` items into `out` without clearing existing items,
    /// preserving FIFO order. Returns the number of items moved.
    ///
    /// Lock-free emptiness gate (`#15151`): an empty inbox returns `0` without
    /// taking the mutex.
    pub(in crate::afxdp) fn drain_append_into(&self, out: &mut Vec<T>, budget: usize) -> usize {
        if budget == 0 || !self.has_pending() {
            return 0;
        }
        let mut pending = self.lock_recover();
        let take = pending.len().min(budget);
        out.extend(pending.drain(..take));
        self.sync_pending_count(&pending);
        take
    }

    /// Atomically close the inbox and drain all remaining items. Idempotent: a
    /// second call drains nothing and never reopens the inbox.
    pub(in crate::afxdp) fn close_and_drain(&self) -> Vec<T> {
        let mut pending = self.lock_recover();
        self.closed.store(true, Ordering::Release);
        let drained: Vec<T> = pending.drain(..).collect();
        self.sync_pending_count(&pending);
        drained
    }

    /// Re-queue drained survivors at the front in their original order.
    #[cfg(test)]
    pub(in crate::afxdp) fn requeue_front(&self, items: Vec<T>) {
        if items.is_empty() {
            return;
        }
        let mut pending = self.lock_recover();
        for item in items.into_iter().rev() {
            pending.push_front(item);
        }
        self.sync_pending_count(&pending);
    }

    /// Acquire the underlying mutex directly for contention and poison tests.
    #[cfg(test)]
    pub(in crate::afxdp) fn lock_for_test(&self) -> MutexGuard<'_, VecDeque<T>> {
        self.lock_recover()
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn is_poisoned(&self) -> bool {
        self.pending.is_poisoned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn try_push_refuses_busy_full_and_closed_distinctly_17291() {
        static POISON_COUNT: AtomicU64 = AtomicU64::new(0);
        let inbox: BoundedInbox<u32, 3> = BoundedInbox::new(&POISON_COUNT);

        // Contended lock -> Busy, leaving depth unchanged. Also pin presizing.
        let guard = inbox.lock_for_test();
        assert!(
            guard.capacity() >= 3,
            "BoundedInbox must presize VecDeque to at least CAP"
        );
        assert_eq!(inbox.try_push(10), Err(Refused::Busy(10)));
        drop(guard);
        assert_eq!(inbox.pending_len(), 0);

        // Fill to capacity -> Full on CAP + 1.
        assert_eq!(inbox.try_push(1), Ok(()));
        assert_eq!(inbox.try_push(2), Ok(()));
        assert_eq!(inbox.try_push(3), Ok(()));
        assert_eq!(inbox.pending_len(), 3);
        assert_eq!(inbox.try_push(4), Err(Refused::Full(4)));

        // Close and drain -> Closed on subsequent try_push and push.
        let drained = inbox.close_and_drain();
        assert_eq!(drained, vec![1, 2, 3]);
        assert!(inbox.is_closed());
        assert_eq!(inbox.pending_len(), 0);
        assert!(!inbox.has_pending());
        assert_eq!(inbox.try_push(5), Err(Refused::Closed(5)));
        assert_eq!(inbox.push(6), Err(Refused::Closed(6)));
        assert!(inbox.close_and_drain().is_empty());
        assert_eq!(POISON_COUNT.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn idle_drain_uses_lock_free_emptiness_gate_17291() {
        static POISON_COUNT: AtomicU64 = AtomicU64::new(0);
        let inbox: BoundedInbox<u32, 8> = BoundedInbox::new(&POISON_COUNT);

        // Hold the mutex while the inbox is empty: both drain variants and
        // pending queries must return without deadlocking on the mutex.
        let _guard = inbox.lock_for_test();
        assert!(!inbox.has_pending());
        assert_eq!(inbox.pending_len(), 0);

        let mut out = vec![99];
        assert!(!inbox.drain_into(&mut out, 4));
        assert!(out.is_empty(), "drain_into must clear out even when idle");

        let mut appended = vec![77];
        assert_eq!(inbox.drain_append_into(&mut appended, 4), 0);
        assert_eq!(
            appended,
            vec![77],
            "drain_append_into must preserve existing items"
        );
    }

    #[test]
    fn blocking_push_waits_out_contention_and_enforces_cap_17291() {
        static POISON_COUNT: AtomicU64 = AtomicU64::new(0);
        let inbox = Arc::new(BoundedInbox::<u32, 2>::new(&POISON_COUNT));
        let guard = inbox.lock_for_test();

        let pusher = {
            let inbox = Arc::clone(&inbox);
            std::thread::spawn(move || inbox.push(42))
        };
        std::thread::sleep(Duration::from_millis(20));
        assert!(!pusher.is_finished(), "blocking push must wait on mutex");
        drop(guard);
        assert_eq!(pusher.join().expect("pusher"), Ok(()));
        assert_eq!(inbox.pending_len(), 1);

        assert_eq!(inbox.push(43), Ok(()));
        assert_eq!(inbox.push(44), Err(Refused::Full(44)));
    }

    #[test]
    fn drain_into_drain_append_into_and_requeue_front_preserve_fifo_17291() {
        static POISON_COUNT: AtomicU64 = AtomicU64::new(0);
        let inbox: BoundedInbox<u32, 8> = BoundedInbox::new(&POISON_COUNT);
        for v in 1..=5 {
            inbox.try_push(v).unwrap();
        }

        let mut out = vec![999];
        assert!(inbox.drain_into(&mut out, 2), "3 items remain");
        assert_eq!(out, vec![1, 2]);
        assert_eq!(inbox.pending_len(), 3);

        // Re-queue survivors at the front in order.
        inbox.requeue_front(out);
        assert_eq!(inbox.pending_len(), 5);

        let mut appended = vec![0];
        assert_eq!(inbox.drain_append_into(&mut appended, 3), 3);
        assert_eq!(appended, vec![0, 1, 2, 3]);
        assert_eq!(inbox.pending_len(), 2);

        let mut tail = Vec::new();
        assert!(!inbox.drain_into(&mut tail, 8), "inbox now empty");
        assert_eq!(tail, vec![4, 5]);
        assert_eq!(inbox.pending_len(), 0);
    }

    #[test]
    fn poison_recovery_clears_poison_counts_once_and_never_sticks_busy_17291() {
        static POISON_COUNT: AtomicU64 = AtomicU64::new(0);
        let inbox: BoundedInbox<u32, 8> = BoundedInbox::new(&POISON_COUNT);
        inbox.try_push(1).unwrap();

        // Poison the inbox mutex via a panicking scoped thread.
        let panicked = std::thread::scope(|s| {
            s.spawn(|| {
                let mut guard = inbox.lock_for_test();
                guard.push_back(2);
                panic!("simulated panic while holding BoundedInbox mutex");
            })
            .join()
        });
        assert!(panicked.is_err());
        assert!(inbox.is_poisoned());

        // First try_push after poison must recover (NOT return Busy!), clear
        // poison, resync pending_count, and increment the counter exactly once.
        assert_eq!(inbox.try_push(3), Ok(()));
        assert!(!inbox.is_poisoned(), "recovery must clear_poison()");
        assert_eq!(
            POISON_COUNT.load(Ordering::Relaxed),
            1,
            "poison counter must increment exactly once per poison event"
        );
        assert_eq!(inbox.pending_len(), 3);

        // Subsequent pushes and drains take the clean fast path and do NOT
        // recount.
        assert_eq!(inbox.try_push(4), Ok(()));
        assert_eq!(inbox.push(5), Ok(()));
        let mut out = Vec::new();
        assert!(!inbox.drain_into(&mut out, 8));
        assert_eq!(out, vec![1, 2, 3, 4, 5]);
        assert_eq!(
            POISON_COUNT.load(Ordering::Relaxed),
            1,
            "subsequent operations must not recount after clear_poison()"
        );

        // Blocking path (close_and_drain) also recovers a fresh poison once.
        inbox.try_push(10).unwrap();
        let panicked2 = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = inbox.lock_for_test();
                panic!("second simulated panic");
            })
            .join()
        });
        assert!(panicked2.is_err());
        assert!(inbox.is_poisoned());
        assert_eq!(inbox.close_and_drain(), vec![10]);
        assert!(!inbox.is_poisoned());
        assert_eq!(POISON_COUNT.load(Ordering::Relaxed), 2);
        assert_eq!(inbox.try_push(11).unwrap_err().into_inner(), 11);
        assert_eq!(POISON_COUNT.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn poisoned_drain_into_recovers_committed_prefix_and_counts_once_17291() {
        static POISON_COUNT: AtomicU64 = AtomicU64::new(0);
        let inbox: BoundedInbox<u32, 8> = BoundedInbox::new(&POISON_COUNT);
        inbox.try_push(7).unwrap();
        inbox.try_push(8).unwrap();

        let panicked = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = inbox.lock_for_test();
                panic!("simulated panic before drain_into");
            })
            .join()
        });
        assert!(panicked.is_err());
        assert!(inbox.is_poisoned());

        let mut out = Vec::with_capacity(4);
        assert!(inbox.drain_into(&mut out, 1), "one item remains");
        assert_eq!(out, vec![7]);
        assert!(!inbox.is_poisoned(), "drain_into must clear_poison()");
        assert_eq!(POISON_COUNT.load(Ordering::Relaxed), 1);

        // Second drain takes clean fast path and does not recount.
        assert!(!inbox.drain_into(&mut out, 4));
        assert_eq!(out, vec![8]);
        assert_eq!(POISON_COUNT.load(Ordering::Relaxed), 1);
    }
}
