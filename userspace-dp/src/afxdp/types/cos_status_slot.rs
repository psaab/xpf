// #19470: consumer-acknowledged per-worker CoS status snapshot slot and
// bounded worker-local sojourn window-peak tracker. Extracted into its own
// submodule so `types/runtime.rs` stays below the modularity refactor floor.

use super::*;

/// #19470: immutable per-worker CoS status snapshot published via `ArcSwap`.
/// Pairing `publish_seq` and `peak_seq` with `statuses` inside the same `Arc`
/// makes the snapshot and its sequence metadata atomically inseparable: a
/// coordinator read can never acknowledge a newer sequence than the statuses
/// it actually loaded, and a concurrent quiet publish (`peak_seq <= prev_acked`)
/// cannot double-report an already-consumed spike.
#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct WorkerCoSStatusSnapshot {
    pub(in crate::afxdp) publish_seq: u64,
    /// Highest originating `publish_seq` among all non-zero retained sojourn
    /// window peaks in `statuses` (`0` when no queue holds an unacked peak).
    /// Remains unchanged across quiet re-publishes so a concurrent quiet
    /// publish that raced with `consume_snapshot()` satisfies
    /// `peak_seq <= prev_acked` and is suppressed on the next read.
    pub(in crate::afxdp) peak_seq: u64,
    pub(in crate::afxdp) statuses: Vec<crate::protocol::CoSInterfaceStatus>,
}

/// Cache-line-aligned `AtomicU64` so coordinator `fetch_max` acknowledgements
/// never false-share with the worker's `ArcSwap` publish pointer.
#[repr(align(64))]
struct CacheAlignedAtomicU64(AtomicU64);

/// #19470: lock-free per-worker CoS status publish slot shared between the
/// owner worker (100 ms producer) and the coordinator status reader (~1 Hz
/// consumer).
///
/// The worker writes snapshots via [`Self::store`] and reads
/// [`Self::acked_publish_seq`] to learn which published sojourn window peaks
/// have been consumed by the coordinator. Non-consuming readers call
/// [`Self::peek_snapshot`], which never mutates `acked_publish_seq`.
/// Authoritative status polls call [`Self::consume_snapshot`], which
/// atomically advances `acked_publish_seq` via `fetch_max` and reports
/// whether `snapshot.peak_seq > prev_acked`.
#[repr(C, align(64))]
pub(in crate::afxdp) struct WorkerCoSStatusSlot {
    snapshot: ArcSwap<WorkerCoSStatusSnapshot>,
    acked_publish_seq: CacheAlignedAtomicU64,
}

impl WorkerCoSStatusSlot {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(WorkerCoSStatusSnapshot::default()),
            acked_publish_seq: CacheAlignedAtomicU64(AtomicU64::new(0)),
        }
    }

    /// Worker-side read of the highest `publish_seq` already consumed by the
    /// coordinator. Pairs with `fetch_max(..., Ordering::AcqRel)` in
    /// [`Self::consume_snapshot`].
    #[inline]
    pub(in crate::afxdp) fn acked_publish_seq(&self) -> u64 {
        self.acked_publish_seq.0.load(Ordering::Acquire)
    }

    /// Worker-side atomic publication of a newly built snapshot.
    #[inline]
    pub(in crate::afxdp) fn store(&self, snapshot: Arc<WorkerCoSStatusSnapshot>) {
        self.snapshot.store(snapshot);
    }

    /// Coordinator-side pure peek: loads the latest snapshot WITHOUT advancing
    /// `acked_publish_seq`. Returns `(snapshot, window_peak_fresh)` where
    /// `window_peak_fresh` is `true` iff `snapshot.peak_seq > acked_publish_seq`.
    /// Used by `project_status()`, `write_state()`, `SuppressStatus` probes,
    /// and non-consuming RPCs so they never steal or zero unread peaks.
    #[inline]
    pub(in crate::afxdp) fn peek_snapshot(&self) -> (Arc<WorkerCoSStatusSnapshot>, bool) {
        let snapshot = self.snapshot.load_full();
        if snapshot.publish_seq == 0 {
            return (snapshot, false);
        }
        let acked = self.acked_publish_seq.0.load(Ordering::Acquire);
        let fresh = snapshot.peak_seq > acked;
        (snapshot, fresh)
    }

    /// Coordinator-side read and consumer acknowledgement. Atomically advances
    /// `acked_publish_seq` to `max(acked_publish_seq, snapshot.publish_seq)`
    /// and returns `(snapshot, window_peak_fresh)` where `window_peak_fresh`
    /// is `true` iff `snapshot.peak_seq > prev_acked`. Both back-to-back reads
    /// of the same snapshot and a concurrent quiet re-publish whose `peak_seq`
    /// was already acked observe `window_peak_fresh == false`.
    #[inline]
    pub(in crate::afxdp) fn consume_snapshot(&self) -> (Arc<WorkerCoSStatusSnapshot>, bool) {
        let snapshot = self.snapshot.load_full();
        let seq = snapshot.publish_seq;
        if seq == 0 {
            return (snapshot, false);
        }
        let prev_acked = self.acked_publish_seq.0.fetch_max(seq, Ordering::AcqRel);
        let fresh = snapshot.peak_seq > prev_acked;
        (snapshot, fresh)
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn load_snapshot_for_test(&self) -> Arc<WorkerCoSStatusSnapshot> {
        self.snapshot.load_full()
    }
}

/// Upper bound on retained per-queue unacknowledged peak entries under an
/// adversarial strictly-decreasing sequence with no coordinator reads (#19470).
pub(in crate::afxdp) const MAX_UNACKED_SOJOURN_PEAK_ENTRIES: usize = 32;

#[derive(Clone, Debug, Default)]
struct QueueUnackedSojournPeaks {
    last_seen_seq: u64,
    entries: VecDeque<(u64, u64)>,
}

/// #19470: worker-owned tracker for unacknowledged CoS sojourn window peaks.
///
/// Lives exclusively on the owner worker thread (zero atomics, zero locks,
/// never touched on the per-packet fast path — only at the ~100 ms CoS status
/// publish cadence). For each `(ifindex, queue_id)`, maintains a bounded
/// monotonic-decreasing deque of `(publish_seq, fresh_peak_ns)` entries so
/// that for any coordinator `acked_seq`, `entries.front().1` equals the exact
/// maximum sojourn peak across all worker publishes with
/// `acked_seq < seq <= current_publish_seq` (unless >32 strictly decreasing
/// unacked spikes arrived with zero reads, in which case tail coalescing
/// conservatively extends the newest tail entry's larger peak to `publish_seq`
/// so memory stays O(1) without dropping a spike).
#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct WorkerCoSSojournPeakState {
    next_publish_seq: u64,
    unacked_peaks: FastMap<(i32, u8), QueueUnackedSojournPeaks>,
}

impl WorkerCoSSojournPeakState {
    /// #19470: drop retained unacked peaks when CoS queue runtimes are reset
    /// on a CoS config reload (`cos_changed`), while preserving monotonic
    /// `next_publish_seq` so `acked_publish_seq` never regresses and
    /// `sojourn_window_peak_ns <= sojourn_peak_ns` holds across reloads.
    pub(in crate::afxdp) fn clear_unacked_peaks(&mut self) {
        self.unacked_peaks.clear();
    }

    /// Fold each queue's newly taken `sojourn_window_peak_ns` delta with any
    /// still-unacknowledged peaks from prior worker publishes (`seq > acked_seq`),
    /// update `statuses` in place with the retained window peaks, prune acked
    /// entries and vanished queues, and return `(publish_seq, peak_seq)`.
    pub(in crate::afxdp) fn apply_unacked_peaks(
        &mut self,
        acked_seq: u64,
        statuses: &mut [crate::protocol::CoSInterfaceStatus],
    ) -> (u64, u64) {
        let publish_seq = self.next_publish_seq.saturating_add(1);
        self.next_publish_seq = publish_seq;
        let mut peak_seq = 0u64;

        for iface in statuses.iter_mut() {
            let ifindex = iface.ifindex;
            for queue in &mut iface.queues {
                let key = (ifindex, queue.queue_id);
                let fresh_peak = queue.sojourn_window_peak_ns;
                if fresh_peak == 0 {
                    if let Some(state) = self.unacked_peaks.get_mut(&key) {
                        state.last_seen_seq = publish_seq;
                        while state
                            .entries
                            .front()
                            .is_some_and(|&(seq, _)| seq <= acked_seq)
                        {
                            state.entries.pop_front();
                        }
                        if let Some(&(_, peak)) = state.entries.front() {
                            queue.sojourn_window_peak_ns = peak;
                            if let Some(&(newest_seq, _)) = state.entries.back() {
                                peak_seq = peak_seq.max(newest_seq);
                            }
                        }
                    }
                    continue;
                }

                let state = self.unacked_peaks.entry(key).or_default();
                state.last_seen_seq = publish_seq;
                while state
                    .entries
                    .front()
                    .is_some_and(|&(seq, _)| seq <= acked_seq)
                {
                    state.entries.pop_front();
                }
                while state
                    .entries
                    .back()
                    .is_some_and(|&(_, back_peak)| back_peak <= fresh_peak)
                {
                    state.entries.pop_back();
                }
                if state.entries.len() >= MAX_UNACKED_SOJOURN_PEAK_ENTRIES {
                    // Pop-while-<= above guarantees `last.1 > fresh_peak`.
                    // Extend its sequence to `publish_seq` so memory stays O(1)
                    // and no unacked spike is dropped.
                    if let Some(last) = state.entries.back_mut() {
                        last.0 = publish_seq;
                    }
                } else {
                    state.entries.push_back((publish_seq, fresh_peak));
                }
                if let Some(&(_, peak)) = state.entries.front() {
                    queue.sojourn_window_peak_ns = peak;
                }
                if let Some(&(newest_seq, _)) = state.entries.back() {
                    peak_seq = peak_seq.max(newest_seq);
                }
            }
        }

        self.unacked_peaks
            .retain(|_, state| state.last_seen_seq == publish_seq && !state.entries.is_empty());
        (publish_seq, peak_seq)
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn tracked_queue_count(&self) -> usize {
        self.unacked_peaks.len()
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn queue_entry_count(&self, ifindex: i32, queue_id: u8) -> usize {
        self.unacked_peaks
            .get(&(ifindex, queue_id))
            .map_or(0, |state| state.entries.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_cos_status_slot_cache_line_layout_19470() {
        assert_eq!(
            std::mem::align_of::<WorkerCoSStatusSlot>(),
            64,
            "WorkerCoSStatusSlot must be 64-byte cache-line aligned",
        );
        assert_eq!(
            std::mem::size_of::<WorkerCoSStatusSlot>(),
            128,
            "WorkerCoSStatusSlot must span two isolated 64-byte cache lines",
        );
        assert!(
            std::mem::offset_of!(WorkerCoSStatusSlot, acked_publish_seq) >= 64,
            "acked_publish_seq must sit on a separate cache line from snapshot ArcSwap",
        );
    }
}
