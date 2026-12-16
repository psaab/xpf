//! #7156: deadline-ordered, budgeted scheduling for the per-worker
//! `pending_neigh` buffer.
//!
//! ## The cost this replaces, measured before it was written
//!
//! `retry_pending_neigh` used to snapshot EVERY unresolved key into a fresh
//! `Vec` and walk all of them, on every sweep, with the only bound an
//! empty-map early-out — and it runs TWICE per poll iteration
//! (`worker/lifecycle.rs`, the RX-empty branch and the post-batch call).
//! Timings on the release build, one binding, keys unresolved and not due:
//!
//! | pending keys | ns/sweep | ns/key | Vec bytes/sweep |
//! |--------------|----------|--------|-----------------|
//! | 0            | 8        | —      | 0               |
//! | 64           | 2 673    | 41.8   | 1 536           |
//! | 1 024        | 40 709   | 39.8   | 24 576          |
//! | 4 096 (cap)  | 182 207  | 44.5   | 98 304          |
//!
//! A healthy binding holds zero pending keys and pays 8 ns, which is why this
//! never showed up in ordinary profiling. At the `MAX_PENDING_NEIGH` cap it is
//! ~182 us per sweep, ~364 us per poll iteration, plus ~196 KiB of allocation
//! per poll — an idle worker core spent entirely on bookkeeping for hops whose
//! packets are already being dropped and negatively cached. Filling that cap is
//! attacker-reachable (a scan across distinct unresolved next-hops), and the
//! cost lands on forwarding for unrelated traffic on the same worker.
//!
//! The per-key cost is dominated by the `dynamic_neighbors` lookup, which takes
//! a SHARD MUTEX (`ShardedNeighborMap::get`) — so the sweep is not merely
//! O(all-keys) arithmetic, it is O(all-keys) lock acquisitions contending with
//! the resolver thread that writes those shards. That is the #1187 constraint
//! `stage_screen_check` documents for the aggregate screen counters, arriving
//! here through a different door.
//!
//! ## Generational invalidation and bounded tombstones (#20525)
//!
//! A resolution pass walks `pending_neigh` directly without popping from the
//! heap, so removing a resolved or timed-out key during a resolution pass leaves
//! its prior heap entry behind. Without per-key generations, re-buffering the
//! same key before that orphan's deadline arrives would allow the orphan to
//! adopt the newly buffered entry and re-arm a duplicate schedule slot on every
//! flap cycle.
//!
//! To prevent orphan adoption and unbounded heap growth:
//!
//! * Every `arm(key, due_ns)` allocates a monotonic generation stored in
//!   `live_gen[key]` and stamped into the pushed `Armed` entry.
//! * `disarm(key)` (invoked when a key is removed from `pending_neigh`, e.g.
//!   during a resolution pass) removes `key` from `live_gen` and clears the
//!   heap immediately whenever `live_gen` becomes empty.
//! * `pop_due(now_ns)` discards any popped heap entry whose generation does not
//!   match `live_gen.get(&key)` without surfacing it to the caller or counting
//!   a sweep visit.
//! * Periodic compaction keeps `heap.len() <= max(64, 4 * live_gen.len())`.
//! * [`PendingNeighSchedule::len`] reports the number of live armed keys
//!   (`live_gen.len()`), which matches `pending_neigh.len()`.
//!
//! ## Freshness: what changed, stated plainly
//!
//! The old sweep re-checked EVERY key against both neighbor maps on every
//! poll, so a resolved packet was dispatched on the next poll. Deadline order
//! alone would not do that: a key's own schedule has nothing actionable between
//! its last probe (queued + 260 ms) and its timeout (800 ms–2 s), so a neighbour
//! that resolved at 300 ms would wait until the timeout deadline to be noticed —
//! a correctness regression, not just a latency one, since the packet would be
//! dropped as timed out.
//!
//! Hence [`RESOLUTION_RECHECK_INTERVAL_NS`]: a surviving key is re-armed at
//! `min(next probe slot, timeout instant, now + recheck)`, so it is revisited at
//! least that often regardless of where it sits in its probe schedule. Worst-case
//! added dispatch latency for a resolved packet is one recheck interval, against
//! a 10 ms first probe and a 800 ms–2 s timeout.
//!
//! Under a poll rate too low to fund every key's recheck within the budget, the
//! effective recheck interval stretches. That is the correct degradation: the
//! budget bounds the work, and because the heap is deadline-ordered the entries
//! that fall behind are the ones with the LATEST deadlines, so timeouts and
//! probes — which have earlier deadlines — keep firing on schedule.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::IpAddr;

use super::FastMap;

/// Maximum pending-neigh keys visited per sweep. Bounds worst-case sweep cost
/// at ~`BUDGET * 45 ns` (~2.9 us here) independent of how many keys are
/// pending, against ~182 us for the unbounded walk at the 4096 cap.
///
/// Not a fairness knob: the heap is deadline-ordered, so a budget cut short
/// leaves the LATEST-deadline entries unvisited and the earliest — timeouts and
/// due probes — always win. Raising it trades worst-case poll latency for
/// recheck throughput at a large pending population.
pub(super) const PENDING_NEIGH_SWEEP_BUDGET: usize = 64;

/// Backstop bound on how long a key can go unvisited while it has no probe slot
/// and no timeout due.
///
/// This is NOT what keeps resolution prompt — the generation gate in
/// `retry_pending_neigh` does that, walking every key on the sweep after any
/// neighbour insert, so a dynamically-resolved hop dispatches with exactly the
/// pre-#7156 latency. This covers the case that gate cannot see: the STATIC
/// `forwarding.neighbors` map, which changes on config apply rather than
/// through `ShardedNeighborMap`, and so bumps no insert generation.
///
/// #9071: this used to say "the ONE case", and that was false. Two DYNAMIC
/// paths were also invisible to the gate -- `bulk_replace_neighbors` and
/// `learn_pair_if_changed` bumped only the shard epoch, never the insert
/// generation -- so the netlink bulk sync and the #1787 RX source-MAC transit
/// learn both relied on this backstop without saying so. Both now bump, and the
/// static map is genuinely the remaining case.
///
/// The correction matters more than the latency it fixed: a reader tuning
/// RESOLUTION_RECHECK_INTERVAL_NS upward on the strength of "the one case is the
/// static map" would have converted a bounded 50 ms delay on two live paths into
/// a real drop. A rationale that has silently stopped being true is the kind
/// that gets acted on later.
///
/// Sized against that: a config apply is a human-scale event, and 50 ms is far
/// inside the 800 ms–2 s pending timeout, so a statically-configured neighbour
/// resolves a buffered packet long before it could be dropped. Cost at the
/// MAX_PENDING_NEIGH cap is ~4096 x 45 ns per 50 ms, under 0.4% of a core.
///
/// Do not shorten it to buy freshness the gate already provides: at 1 ms the
/// same arithmetic is ~18% of a core at the cap, which is most of the cost this
/// module exists to remove.
pub(super) const RESOLUTION_RECHECK_INTERVAL_NS: u64 = 50_000_000; // 50 ms

/// One armed key. Ordered by deadline first so the heap is a deadline queue;
/// the key and monotonic generation break ties deterministically.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Armed {
    due_ns: u64,
    key: (i32, IpAddr),
    epoch: u64,
}

/// Deadline-ordered arming for one binding's `pending_neigh` map.
///
/// Holds no packet state: the map remains authoritative and this only decides
/// WHEN a key is next looked at. Generational tracking in `live_gen` prevents
/// resolution-pass orphans from adopting re-buffered keys (#20525) and bounds
/// stale heap entries to `max(64, 4 * live_gen.len())`.
#[derive(Default, Debug)]
pub(super) struct PendingNeighSchedule {
    heap: BinaryHeap<Reverse<Armed>>,
    live_gen: FastMap<(i32, IpAddr), u64>,
    next_gen: u64,
}

impl PendingNeighSchedule {
    /// Arm `key` to be visited at `due_ns`, superseding any prior armed entry
    /// for `key`.
    #[inline]
    pub(super) fn arm(&mut self, key: (i32, IpAddr), due_ns: u64) {
        self.next_gen = self.next_gen.wrapping_add(1);
        if self.next_gen == 0 {
            self.next_gen = 1;
        }
        let epoch = self.next_gen;
        self.live_gen.insert(key, epoch);
        self.heap.push(Reverse(Armed { due_ns, key, epoch }));
        let compact_threshold = self.live_gen.len().saturating_mul(4).max(64);
        if self.heap.len() > compact_threshold {
            self.heap
                .retain(|Reverse(a)| self.live_gen.get(&a.key).copied() == Some(a.epoch));
        }
    }

    /// Disarm `key` when it is removed from `pending_neigh` without being
    /// popped (e.g. during a resolution pass). Any orphaned heap entry is
    /// discarded lazily on pop or immediately if no live keys remain.
    #[inline]
    pub(super) fn disarm(&mut self, key: (i32, IpAddr)) {
        self.live_gen.remove(&key);
        if self.live_gen.is_empty() {
            self.heap.clear();
        }
    }

    /// Pop the earliest-deadline live key if it is due at `now_ns`, skipping
    /// any orphaned/superseded entries, else `None`.
    ///
    /// With nothing due, a sweep costs one heap peek regardless of how many
    /// keys are pending.
    #[inline]
    pub(super) fn pop_due(&mut self, now_ns: u64) -> Option<(i32, IpAddr)> {
        loop {
            match self.heap.peek() {
                Some(Reverse(top)) if top.due_ns <= now_ns => {
                    let Reverse(armed) = self.heap.pop()?;
                    if self.live_gen.get(&armed.key).copied() == Some(armed.epoch) {
                        self.live_gen.remove(&armed.key);
                        if self.live_gen.is_empty() {
                            self.heap.clear();
                        }
                        return Some(armed.key);
                    }
                }
                _ => return None,
            }
        }
    }

    /// Number of live armed keys (equal to `pending_neigh.len()`).
    #[inline]
    pub(super) fn len(&self) -> usize {
        self.live_gen.len()
    }

    /// Raw heap depth including any uncollected orphans, for tests.
    #[cfg(test)]
    pub(super) fn raw_heap_len(&self) -> usize {
        self.heap.len()
    }

    /// Earliest armed deadline among live entries, for tests and telemetry.
    #[cfg(test)]
    pub(super) fn next_due_ns(&self) -> Option<u64> {
        self.heap
            .iter()
            .filter(|Reverse(a)| self.live_gen.get(&a.key).copied() == Some(a.epoch))
            .map(|Reverse(a)| a.due_ns)
            .min()
    }
}

/// When a surviving unresolved key should next be visited.
///
/// `min` of three independent clocks:
/// * its timeout instant, so a timed-out key is popped at the right moment
///   rather than a recheck tick later;
/// * its next probe slot, if the schedule has one left;
/// * `now + recheck`, so resolution is noticed even between slots.
///
/// Saturating throughout: `queued_ns + timeout` cannot wrap the sweep into
/// never visiting a key, which would leak a UMEM frame for the life of the
/// process.
#[inline]
pub(super) fn next_due_for_pending(
    now_ns: u64,
    queued_ns: u64,
    probe_attempts: u8,
    timeout_ns: u64,
    probe_schedule_ns: &[u64],
) -> u64 {
    // The instant the timeout comparison `elapsed > timeout` first holds.
    let timeout_at = queued_ns.saturating_add(timeout_ns).saturating_add(1);
    let mut due = timeout_at;
    if let Some(&slot) = probe_schedule_ns.get(probe_attempts as usize) {
        due = due.min(queued_ns.saturating_add(slot));
    }
    // Clamp forward of `now`: a sweep uses ONE `now_ns` for all its pops, so a
    // key re-armed at or before it would be popped again in the same sweep. The
    // iface-name-miss path does not advance `probe_attempts`, so its next slot
    // stays in the past and it would re-arm in the past every time -- consuming
    // the whole budget and starving every other key. Clamping makes each key
    // visitable at most once per sweep, which is what makes the budget a
    // fairness bound rather than just a cost bound.
    due.min(now_ns.saturating_add(RESOLUTION_RECHECK_INTERVAL_NS))
        .max(now_ns.saturating_add(1))
}

#[cfg(test)]
mod tests_20525 {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn resolution_pass_disarm_and_rebuffer_cannot_adopt_orphan_20525() {
        let mut sched = PendingNeighSchedule::default();
        let k1 = (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let k2 = (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));

        // Buffer k1 (due at 100) and k2 (due at 500) so the heap stays non-empty.
        sched.arm(k1, 100);
        sched.arm(k2, 500);
        assert_eq!(sched.len(), 2);

        // Resolution pass resolves & removes k1 without popping, then k1 re-buffers
        // with a later deadline (300) before the orphan (100) fires.
        sched.disarm(k1);
        assert_eq!(sched.len(), 1);
        sched.arm(k1, 300);
        assert_eq!(sched.len(), 2);
        assert_eq!(sched.next_due_ns(), Some(300));

        // At t=150, the orphan (due=100) is silently discarded; k1 is NOT visited early.
        assert_eq!(sched.pop_due(150), None);
        assert_eq!(sched.len(), 2);

        // At t=300, k1 pops exactly once; no duplicate entry remains.
        assert_eq!(sched.pop_due(300), Some(k1));
        assert_eq!(sched.pop_due(300), None);
        assert_eq!(sched.len(), 1);
    }

    #[test]
    fn repeated_resolve_rebuffer_cycles_keep_heap_bounded_20525() {
        let mut sched = PendingNeighSchedule::default();
        let anchor = (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)));
        let flap = (10, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        sched.arm(anchor, 1_000_000_000);

        for i in 1..=200u64 {
            sched.arm(flap, i * 1_000);
            sched.disarm(flap);
            sched.arm(flap, i * 1_000 + 50_000);
            assert_eq!(sched.len(), 2);
            assert!(
                sched.raw_heap_len() <= 65,
                "raw heap depth {} exceeded compaction bound at iteration {i}",
                sched.raw_heap_len()
            );
        }
        // Only the final live deadline for `flap` pops; all earlier orphans are ignored.
        assert_eq!(sched.pop_due(200 * 1_000 + 49_999), None);
        assert_eq!(sched.pop_due(200 * 1_000 + 50_000), Some(flap));
        assert_eq!(sched.pop_due(200 * 1_000 + 50_000), None);
    }
}
