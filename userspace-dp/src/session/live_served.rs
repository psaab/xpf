//! #19046: per-incarnation live packet-admission clocks for the `#19063` restore
//! close fence.
//!
//! The `#19063` restore fence previously read only the shared row's ct-slice
//! published `last_served_ns` (restamped roughly every 10 s). A packet admitted
//! on another worker during the final publication interval before a hold ended
//! was invisible to the expiring copy, allowing a live session to be closed.
//!
//! This module ties restore-fence evidence directly to packet admission without
//! growing `SessionEntry` (pinned at 648 B by `#18722`), without adding any
//! `SessionKey` hash on the `#18533` established cache-hit path, and without
//! taking any lock on packet admission:
//! - Each tracked shared forward incarnation `(forward_key, session_id)` (non-zero
//!   `session_id` only) owns one `Arc<LiveServedClock>` in [`LiveServedRegistry`],
//!   maintained under `shared_sessions` on publish/remove/clear (leaf lock).
//! - Worker `SessionTable`s cache `Option<LiveServedSlot>` in a slab-handle-indexed
//!   side vector (`live_served_slots`), so packet admission indexes by `handle`
//!   in O(1) with zero hashing.
//! - Packet admission compares `now_ns - last_stamped_ns` in worker-private memory
//!   and executes at most one relaxed/release `fetch_max` per
//!   [`LIVE_SERVED_THROTTLE_NS`] (250 ms) per flow, and always immediately on the
//!   first admitted packet (`last_stamped_ns == 0`).
//! - Because the restore fence's minimum hold is `fence_evidence_cadence_ns +
//!   SESSION_GC_INTERVAL_NS` (>= 1 s, ~14 s in production) > 250 ms and a hold
//!   only closes when `hold.seen == shared` (any change in `last_served_ns`
//!   forces `KeepAlive` or a fresh `Defer`, even when `window < hold`):
//!   - any packet admitted during a hold either stamps immediately (raising
//!     `last_served_ns` so `hold.seen != shared` prevents `Close`) or was
//!     preceded within 250 ms by an already-stamped packet;
//!   - any packet throttled before a hold (`t_pkt < t_pub + 250 ms` with
//!     `t_arm - t_pub > window`) has already aged past `window` by at least
//!     `hold - 250 ms >= 750 ms` before `t_arm + hold` can reach `Close`.

use super::{SessionKey, SessionOrigin};
use crate::hot_hash_seed::HotPathSeededState;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Throttle interval (250 ms) for writing a worker's live packet-admission
/// timestamp to the shared per-incarnation atomic clock.
///
/// Strictly less than the restore fence's minimum hold (`SESSION_GC_INTERVAL_NS`
/// = 1 s), closing the `#19046` publication-lag window while bounding cross-core
/// atomic writes on high-PPS steady-state flows to <= 4/sec per flow.
pub(crate) const LIVE_SERVED_THROTTLE_NS: u64 = 250_000_000;

const _: () = assert!(LIVE_SERVED_THROTTLE_NS < super::SESSION_GC_INTERVAL_NS);

/// Per-incarnation live packet-admission timestamp shared across all workers on
/// this node. Node-local only; never serialized on the HA wire.
#[derive(Debug)]
pub(crate) struct LiveServedClock {
    last_served_ns: AtomicU64,
}

impl LiveServedClock {
    pub(crate) fn new(initial_ns: u64) -> Self {
        Self {
            last_served_ns: AtomicU64::new(initial_ns),
        }
    }

    #[inline]
    pub(crate) fn load(&self) -> u64 {
        self.last_served_ns.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn raise(&self, now_ns: u64) {
        self.last_served_ns.fetch_max(now_ns, Ordering::Release);
    }
}

/// Worker-local slot parallel to `SessionTable::entries`, indexed directly by
/// slab handle (`usize`).
#[derive(Clone, Debug)]
pub(crate) struct LiveServedSlot {
    pub(crate) session_id: u64,
    pub(crate) clock: Arc<LiveServedClock>,
    pub(crate) last_stamped_ns: u64,
}

impl LiveServedSlot {
    #[inline]
    pub(crate) fn note_packet(&mut self, now_ns: u64) {
        if now_ns == 0 {
            return;
        }
        if self.last_stamped_ns == 0
            || now_ns.saturating_sub(self.last_stamped_ns) >= LIVE_SERVED_THROTTLE_NS
        {
            self.clock.raise(now_ns);
            self.last_stamped_ns = now_ns;
        }
    }
}

/// Node-wide registry mapping a shared primary forward key to its current
/// incarnation's `(session_id, Arc<LiveServedClock>)`.
///
/// Always a leaf lock (acquired either under `shared_sessions` or alone); never
/// acquires any other lock while held.
#[derive(Default)]
pub(crate) struct LiveServedRegistry {
    count: AtomicUsize,
    clocks: Mutex<HashMap<SessionKey, (u64, Arc<LiveServedClock>), HotPathSeededState>>,
}

impl LiveServedRegistry {
    #[inline]
    pub(crate) fn has_any(&self) -> bool {
        self.count.load(Ordering::Acquire) != 0
    }

    #[cfg(test)]
    pub(crate) fn assert_uses_hot_path_seeded_hasher(&self) {
        fn pin<K, V>(_: &HashMap<K, V, HotPathSeededState>) {}
        let guard = self
            .clocks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pin(&*guard);
    }

    /// Synchronize the forward key's live clock under `shared_sessions` lock.
    ///
    /// - `session_id == 0` (unknown id, Codex P2b): removes any prior entry so
    ///   an unknown-id publication can never bridge an old incarnation into a
    ///   replacement.
    /// - `origin == SessionOrigin::SharedPromote`: reuses the existing clock on
    ///   same-incarnation republication (preserving worker attachments and
    ///   raising monotonically to `initial_served_ns`), or allocates a fresh
    ///   clock for a new incarnation.
    /// - Other origins: fast-paths out with zero lock acquisitions when the
    ///   registry is empty; otherwise preserves a same-incarnation clock and
    ///   detaches any replaced incarnation's clock.
    pub(crate) fn publish_forward(
        &self,
        key: &SessionKey,
        session_id: u64,
        origin: SessionOrigin,
        initial_served_ns: u64,
    ) {
        if session_id == 0 {
            if !self.has_any() {
                return;
            }
            let mut clocks = self
                .clocks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if clocks.remove(key).is_some() {
                self.count.store(clocks.len(), Ordering::Release);
            }
            return;
        }
        if origin != SessionOrigin::SharedPromote && !self.has_any() {
            return;
        }
        let mut clocks = self
            .clocks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if origin == SessionOrigin::SharedPromote {
            if let Some((prev_id, clock)) = clocks.get(key)
                && *prev_id == session_id
            {
                if initial_served_ns != 0 {
                    clock.raise(initial_served_ns);
                }
                return;
            }
            clocks.insert(
                key.clone(),
                (
                    session_id,
                    Arc::new(LiveServedClock::new(initial_served_ns)),
                ),
            );
            self.count.store(clocks.len(), Ordering::Release);
            return;
        }
        let detach = match clocks.get(key) {
            Some((prev_id, clock)) if *prev_id == session_id => {
                if initial_served_ns != 0 {
                    clock.raise(initial_served_ns);
                }
                false
            }
            Some(_) => true,
            None => false,
        };
        if detach {
            clocks.remove(key);
            self.count.store(clocks.len(), Ordering::Release);
        }
    }

    /// Detach `key`'s clock when the shared primary row is removed.
    pub(crate) fn remove(&self, key: &SessionKey) {
        if !self.has_any() {
            return;
        }
        let mut clocks = self
            .clocks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if clocks.remove(key).is_some() {
            self.count.store(clocks.len(), Ordering::Release);
        }
    }

    /// Clear all tracked clocks when the shared map is cleared.
    pub(crate) fn clear(&self) {
        if !self.has_any() {
            return;
        }
        let mut clocks = self
            .clocks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        clocks.clear();
        self.count.store(0, Ordering::Release);
    }

    /// Clone the live clock handle for `(forward_key, session_id)` if tracked.
    pub(crate) fn get_for_incarnation(
        &self,
        forward_key: &SessionKey,
        session_id: u64,
    ) -> Option<Arc<LiveServedClock>> {
        if session_id == 0 || !self.has_any() {
            return None;
        }
        let clocks = self
            .clocks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        clocks
            .get(forward_key)
            .filter(|(id, _)| *id == session_id)
            .map(|(_, clock)| Arc::clone(clock))
    }

    /// Read the newest packet-admission timestamp for `(forward_key, session_id)`.
    pub(crate) fn read_for_incarnation(&self, forward_key: &SessionKey, session_id: u64) -> u64 {
        if session_id == 0 || !self.has_any() {
            return 0;
        }
        let clocks = self
            .clocks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        clocks
            .get(forward_key)
            .filter(|(id, _)| *id == session_id)
            .map_or(0, |(_, clock)| clock.load())
    }
}
