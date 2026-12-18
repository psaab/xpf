//! #19318: Lock-free-hot-path cross-worker session counter & TCP-flag harvest.
//!
//! Each AF_XDP worker owns an independent [`super::SessionTable`], and RSS
//! hashes forward and reply tuples independently (always differing under SNAT).
//! Only the authoring worker (`!is_reverse && !origin.is_peer_synced()`) emits
//! `SessionDeltaKind::Close` (which drives `RT_FLOW_SESSION_CLOSE`, IPFIX
//! RFC 5103 biflow reverse counters, and top-talker aggregation); sibling
//! `WorkerLocalImport` / `SyncImport` / `SharedMaterialize` replicas retire
//! silently. Without cross-worker counter visibility, reply-direction volume
//! (and responder `observed_tcp_flags`) accounted on a sibling worker is lost
//! on close — regardless of whether the sibling expires before or after the
//! authoring worker, or before any 10 s `ct_slice` pass runs.
//!
//! # HPC & Concurrency Architecture
//! - **Zero `SessionEntry` growth:** `SessionEntry` stays pinned at 648 B
//!   (`#18722`). Per-handle slot metadata lives in a worker-local
//!   handle-indexed sidecar vector (`SessionTable::sibling_counter_slots`).
//! - **Zero hot-path overhead on the authoring worker:** `ForwardFlow`,
//!   `LocalMiss`, and `MissingNeighborSeed` rows never attach a slot, never
//!   touch any atomic, and never acquire any registry lock on packet admission.
//! - **Zero hot-path overhead on idle sibling replicas:** replicas that never
//!   serve a packet never allocate a slot or touch the registry.
//! - **Zero hot-path locks, heap allocations, `LOCK XADD`, or cross-core false
//!   sharing on serving sibling workers:**
//!   - Each worker allocates 64-byte cache-line-aligned atomic counter slots
//!     (`#[repr(C, align(64))]`) exclusively from its OWN paged slab
//!     ([`WorkerCounterPages`]). Two workers never write to the same cache line,
//!     and adjacent sessions never false-share across MESI RFOs.
//!   - Packet #1 on a serving sibling (`is_peer_synced() || SharedPromote`)
//!     pops a free slot from the worker's local page pool and registers it once
//!     in one of 64 shards of [`SessionCounterRegistry`] (keyed by
//!     `(forward_key, session_id)` with [`HotPathSeededState`], `#19405`).
//!   - Packets #2..N index `sibling_counter_slots[handle]` directly (zero
//!     hashing, zero locks) and execute single-writer seqlock-bracketed
//!     `Relaxed`/`Release` stores (plain `mov` on x86_64) into this worker's
//!     L1-d cacheline.
//!   - Slots accumulate strictly the packets/bytes accounted by THIS worker
//!     (never wire-seeded `wire_fwd_packets`/`wire_rev_packets` baselines from
//!     `upsert_synced_with_origin`), making double-counting across HA
//!     `SyncImport`/`SharedPromote` and materialized replicas structurally
//!     impossible.
//! - **Exact close-time merge in every expiry/delete ordering:**
//!   - **Sibling retires first** (expiry, control-close, `LocalSiblingFanout`,
//!     `LocalCloseRetirement`, purge, or re-import): `retire_slot`
//!     unconditionally acquires the shard lock and folds the sibling's exact
//!     local totals into `incarnation.retired` before releasing the slot back to
//!     the worker's free-list. When the authoring worker closes later,
//!     `harvest_and_remove` collects `incarnation.retired` and removes the
//!     incarnation.
//!   - **Authoring worker closes first:** `harvest_and_remove` snapshots every
//!     still-live sibling slot while holding the shard lock, decrements
//!     `active_count` only AFTER the snapshot loop completes, and removes the
//!     incarnation. Because every registered-slot teardown (`retire_slot` /
//!     `detach_slot`) unconditionally acquires the same shard mutex before
//!     returning its slot to `free_list`, no sibling can recycle a slot while a
//!     closer is reading it; late sibling retirement observes the removed
//!     incarnation and returns its slot without creating a zombie.

use super::{SessionCounters, SessionKey};
use crate::hot_hash_seed::HotPathSeededState;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex};

/// Number of independent shards in [`SessionCounterRegistry`].
const COUNTER_SHARD_COUNT: usize = 64;

/// Number of single-writer atomic slots per worker-owned page.
const WORKER_COUNTER_PAGE_LEN: usize = 256;

/// Per-shard upper bound on retired-only (no remaining live slots) incarnations
/// awaiting a close harvest (`64 * 4096 = 262_144` node-wide ceiling), preventing
/// unbounded memory growth if a crash/lost-delete sequence strands a retired row.
const MAX_RETIRED_ONLY_PER_SHARD: usize = 4096;

static NEXT_COUNTER_TABLE_ID: AtomicU64 = AtomicU64::new(1);

/// Allocate a process-unique non-zero table identifier for a [`super::SessionTable`].
pub(crate) fn next_counter_table_id() -> u64 {
    NEXT_COUNTER_TABLE_ID.fetch_add(1, Ordering::Relaxed)
}

/// Aggregated sibling-worker counters and responder TCP flags harvested at
/// session close (or snapshotted for the live BPF conntrack mirror).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SiblingCounterSnapshot {
    pub(crate) counters: SessionCounters,
    pub(crate) observed_tcp_flags: u8,
}

impl SiblingCounterSnapshot {
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.counters.fwd_packets == 0
            && self.counters.fwd_bytes == 0
            && self.counters.rev_packets == 0
            && self.counters.rev_bytes == 0
            && self.observed_tcp_flags == 0
    }

    #[inline]
    pub(crate) fn merge_assign(&mut self, other: Self) {
        self.counters.fwd_packets = self
            .counters
            .fwd_packets
            .saturating_add(other.counters.fwd_packets);
        self.counters.fwd_bytes = self
            .counters
            .fwd_bytes
            .saturating_add(other.counters.fwd_bytes);
        self.counters.rev_packets = self
            .counters
            .rev_packets
            .saturating_add(other.counters.rev_packets);
        self.counters.rev_bytes = self
            .counters
            .rev_bytes
            .saturating_add(other.counters.rev_bytes);
        self.observed_tcp_flags |= other.observed_tcp_flags;
    }

    #[inline]
    pub(crate) fn merge_into_counters(&self, target: &mut SessionCounters) {
        target.fwd_packets = target
            .fwd_packets
            .saturating_add(self.counters.fwd_packets);
        target.fwd_bytes = target.fwd_bytes.saturating_add(self.counters.fwd_bytes);
        target.rev_packets = target
            .rev_packets
            .saturating_add(self.counters.rev_packets);
        target.rev_bytes = target.rev_bytes.saturating_add(self.counters.rev_bytes);
    }
}

/// Single-writer cache-line-isolated atomic counter slot owned exclusively by
/// one worker thread.
///
/// Exact 64-byte size and alignment (`#[repr(C, align(64))]`) keeps all 5
/// payload fields plus the odd/even seqlock counter on a single cache line with
/// zero split-line writes and zero cross-session MESI RFO spills.
///
/// Cold readers (session close / conntrack snapshot) read under the incarnation
/// shard lock while this slot is registered, preventing slot reuse/ABA, and
/// validate the odd/even `seq` counter for a tear-free 5-field snapshot.
#[repr(C, align(64))]
pub(crate) struct WorkerCounterSlot {
    seq: AtomicU64,
    fwd_packets: AtomicU64,
    fwd_bytes: AtomicU64,
    rev_packets: AtomicU64,
    rev_bytes: AtomicU64,
    observed_tcp_flags: AtomicU8,
}

const _: () = assert!(
    std::mem::size_of::<WorkerCounterSlot>() == 64
        && std::mem::align_of::<WorkerCounterSlot>() == 64
);

impl WorkerCounterSlot {
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            fwd_packets: AtomicU64::new(0),
            fwd_bytes: AtomicU64::new(0),
            rev_packets: AtomicU64::new(0),
            rev_bytes: AtomicU64::new(0),
            observed_tcp_flags: AtomicU8::new(0),
        }
    }

    #[inline]
    fn reset(&self) {
        // Called only by the single owner while unregistered from all shards.
        self.seq.store(0, Ordering::Relaxed);
        self.fwd_packets.store(0, Ordering::Relaxed);
        self.fwd_bytes.store(0, Ordering::Relaxed);
        self.rev_packets.store(0, Ordering::Relaxed);
        self.rev_bytes.store(0, Ordering::Relaxed);
        self.observed_tcp_flags.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn store_fwd(&self, packets: u64, bytes: u64, tcp_flags: u8) {
        let s = self.seq.load(Ordering::Relaxed);
        // Enter odd (publishing) state. `fence(Release)` prevents subsequent
        // Relaxed payload stores from hoisting ahead of the odd sequence write
        // on weakly ordered CPUs (compiles to a pure compiler barrier on x86_64).
        self.seq.store(s.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.fwd_packets.store(packets, Ordering::Relaxed);
        self.fwd_bytes.store(bytes, Ordering::Relaxed);
        if tcp_flags != 0 && self.observed_tcp_flags.load(Ordering::Relaxed) != tcp_flags {
            self.observed_tcp_flags.store(tcp_flags, Ordering::Relaxed);
        }
        // Commit even state with Release so all payload writes become visible
        // before the matching even sequence number.
        self.seq.store(s.wrapping_add(2), Ordering::Release);
    }

    #[inline]
    fn store_rev(&self, packets: u64, bytes: u64, tcp_flags: u8) {
        let s = self.seq.load(Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.rev_packets.store(packets, Ordering::Relaxed);
        self.rev_bytes.store(bytes, Ordering::Relaxed);
        if tcp_flags != 0 && self.observed_tcp_flags.load(Ordering::Relaxed) != tcp_flags {
            self.observed_tcp_flags.store(tcp_flags, Ordering::Relaxed);
        }
        self.seq.store(s.wrapping_add(2), Ordering::Release);
    }

    #[inline]
    fn snapshot(&self) -> SiblingCounterSnapshot {
        // Cold-path reader (session close / 1 s conntrack refresh).
        // The single-writer critical section is 4 Relaxed stores (~3 ns), so
        // fast spins almost always succeed on attempt 0. If the writer is
        // preempted mid-update on a busy vCPU, yield so it completes its
        // stores rather than returning a zero/default snapshot.
        for attempt in 0..1024u32 {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                if attempt < 64 {
                    std::hint::spin_loop();
                } else {
                    std::thread::yield_now();
                }
                continue;
            }
            let snap = SiblingCounterSnapshot {
                counters: SessionCounters {
                    fwd_packets: self.fwd_packets.load(Ordering::Relaxed),
                    fwd_bytes: self.fwd_bytes.load(Ordering::Relaxed),
                    rev_packets: self.rev_packets.load(Ordering::Relaxed),
                    rev_bytes: self.rev_bytes.load(Ordering::Relaxed),
                },
                observed_tcp_flags: self.observed_tcp_flags.load(Ordering::Relaxed),
            };
            // Seal Relaxed payload loads before re-checking the sequence
            // (Boehm seqlock Acquire fence pairing with writer's Release fence).
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 == s2 {
                return snap;
            }
            if attempt < 64 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
        // Fallback if the writer stalled across 1024 attempts: return the best
        // current atomic readings rather than zeros.
        SiblingCounterSnapshot {
            counters: SessionCounters {
                fwd_packets: self.fwd_packets.load(Ordering::Relaxed),
                fwd_bytes: self.fwd_bytes.load(Ordering::Relaxed),
                rev_packets: self.rev_packets.load(Ordering::Relaxed),
                rev_bytes: self.rev_bytes.load(Ordering::Relaxed),
            },
            observed_tcp_flags: self.observed_tcp_flags.load(Ordering::Relaxed),
        }
    }
}

/// Fixed-size worker-owned page of single-writer atomic slots. Shared by `Arc`
/// with the registry so a live slot stays valid even if the worker thread drops.
pub(crate) struct WorkerCounterPage {
    slots: Box<[WorkerCounterSlot; WORKER_COUNTER_PAGE_LEN]>,
}

impl WorkerCounterPage {
    fn new() -> Self {
        let slots = std::array::from_fn(|_| WorkerCounterSlot::new());
        Self {
            slots: Box::new(slots),
        }
    }
}

/// Per-worker paged allocator and free-list for [`WorkerCounterSlot`]s.
///
/// Never reallocates existing pages; once warm, slot allocation and recycling
/// are O(1) `Vec` pops/pushes with zero heap allocations and zero cross-worker
/// sharing.
#[derive(Default)]
pub(crate) struct WorkerCounterPages {
    pages: Vec<Arc<WorkerCounterPage>>,
    free_list: Vec<(u32, u16)>,
}

impl WorkerCounterPages {
    pub(crate) fn alloc_slot(&mut self) -> (u32, u16, Arc<WorkerCounterPage>) {
        if let Some((page_idx, slot_offset)) = self.free_list.pop() {
            let page = &self.pages[page_idx as usize];
            page.slots[slot_offset as usize].reset();
            return (page_idx, slot_offset, Arc::clone(page));
        }
        let page_idx = u32::try_from(self.pages.len()).expect("worker counter pages exceed u32");
        let page = Arc::new(WorkerCounterPage::new());
        // Push remaining slots in reverse so slot 0 is handed out first and
        // subsequent slots walk sequentially through the page.
        self.free_list.reserve(WORKER_COUNTER_PAGE_LEN - 1);
        for offset in (1..WORKER_COUNTER_PAGE_LEN).rev() {
            self.free_list.push((page_idx, offset as u16));
        }
        self.pages.push(Arc::clone(&page));
        (page_idx, 0, page)
    }

    #[inline]
    pub(crate) fn store_slot(
        &self,
        page_idx: u32,
        slot_offset: u16,
        is_reverse: bool,
        counters: &SessionCounters,
        tcp_flags: u8,
    ) {
        let slot = &self.pages[page_idx as usize].slots[slot_offset as usize];
        if is_reverse {
            slot.store_rev(counters.rev_packets, counters.rev_bytes, tcp_flags);
        } else {
            slot.store_fwd(counters.fwd_packets, counters.fwd_bytes, tcp_flags);
        }
    }

    /// Return a slot to this worker's free-list. MUST be called only AFTER the
    /// slot has been unregistered from [`SessionCounterRegistry`] under its
    /// shard lock, guaranteeing no concurrent closer can still read it.
    #[inline]
    pub(crate) fn free_slot(&mut self, page_idx: u32, slot_offset: u16) {
        self.free_list.push((page_idx, slot_offset));
    }
}

/// Worker-local sidecar entry parallel to `SessionTable::entries`, indexed by
/// slab handle (`usize`). Keeps `SessionEntry` at its 648 B layout (`#18722`).
#[derive(Clone, Debug)]
pub(crate) struct LocalCounterSlot {
    pub(crate) forward_key: SessionKey,
    pub(crate) session_id: u64,
    pub(crate) page_idx: u32,
    pub(crate) slot_offset: u16,
    /// Packets/bytes accounted strictly by THIS worker on this handle (excludes
    /// wire-seeded `wire_fwd_packets`/`wire_rev_packets` baselines).
    pub(crate) local_counters: SessionCounters,
    pub(crate) local_tcp_flags: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CounterIncarnationKey {
    forward_key: SessionKey,
    session_id: u64,
}

struct LiveSlotEntry {
    table_id: u64,
    handle: usize,
    page: Arc<WorkerCounterPage>,
    slot_offset: u16,
}

struct CounterIncarnation {
    live_slots: Vec<LiveSlotEntry>,
    retired: SiblingCounterSnapshot,
    /// Non-zero monotonic sequence while `live_slots.is_empty()` and `retired`
    /// is non-empty, paired with `CounterShard::retired_only_fifo` for O(1)
    /// bounded eviction.
    retired_only_seq: u64,
}

struct CounterShard {
    entries: HashMap<CounterIncarnationKey, CounterIncarnation, HotPathSeededState>,
    retired_only_count: usize,
    next_retired_seq: u64,
    /// Lazy FIFO of `(retired_only_seq, key)` entries for amortized O(1)
    /// eviction whenever `retired_only_count > MAX_RETIRED_ONLY_PER_SHARD`.
    retired_only_fifo: VecDeque<(u64, CounterIncarnationKey)>,
}

impl Default for CounterShard {
    fn default() -> Self {
        Self {
            entries: HashMap::with_hasher(HotPathSeededState::default()),
            retired_only_count: 0,
            next_retired_seq: 1,
            retired_only_fifo: VecDeque::new(),
        }
    }
}

impl CounterShard {
    fn alloc_retired_seq(&mut self) -> u64 {
        let seq = self.next_retired_seq;
        self.next_retired_seq = self.next_retired_seq.wrapping_add(1).max(1);
        seq
    }

    fn note_retired_only(&mut self, key: &CounterIncarnationKey) -> bool {
        let seq = self.alloc_retired_seq();
        if let Some(inc) = self.entries.get_mut(key) {
            inc.retired_only_seq = seq;
        }
        self.retired_only_count = self.retired_only_count.saturating_add(1);
        self.retired_only_fifo.push_back((seq, key.clone()));
        while let Some((head_seq, head_key)) = self.retired_only_fifo.front() {
            if self
                .entries
                .get(head_key)
                .is_some_and(|inc| inc.live_slots.is_empty() && inc.retired_only_seq == *head_seq)
            {
                break;
            }
            self.retired_only_fifo.pop_front();
        }
        if self.retired_only_fifo.len() > self.retired_only_count.saturating_mul(2).max(256) {
            let entries = &self.entries;
            self.retired_only_fifo.retain(|(s, k)| {
                entries
                    .get(k)
                    .is_some_and(|inc| inc.live_slots.is_empty() && inc.retired_only_seq == *s)
            });
        }
        if self.retired_only_count > MAX_RETIRED_ONLY_PER_SHARD {
            return self.evict_oldest_retired_only();
        }
        false
    }

    fn evict_oldest_retired_only(&mut self) -> bool {
        while let Some((seq, key)) = self.retired_only_fifo.pop_front() {
            let matches = self
                .entries
                .get(&key)
                .is_some_and(|inc| inc.live_slots.is_empty() && inc.retired_only_seq == seq);
            if matches && self.entries.remove(&key).is_some() {
                self.retired_only_count = self.retired_only_count.saturating_sub(1);
                return true;
            }
        }
        false
    }
}

/// Cache-line-isolated per-shard directional activity generations bumped ONLY on
/// cold sibling lifecycle transitions (first packet in a direction on a sibling
/// handle, or slot retirement with non-zero counts). Cold-path resync probes
/// check this atomically before acquiring a shard mutex.
#[repr(C, align(64))]
struct ShardDirGen {
    fwd: AtomicU64,
    rev: AtomicU64,
}

const _: () = assert!(
    std::mem::size_of::<ShardDirGen>() == 64 && std::mem::align_of::<ShardDirGen>() == 64
);

impl ShardDirGen {
    fn new() -> Self {
        Self {
            fwd: AtomicU64::new(0),
            rev: AtomicU64::new(0),
        }
    }

    #[inline]
    fn load(&self, is_reverse: bool) -> u64 {
        if is_reverse {
            self.rev.load(Ordering::Acquire)
        } else {
            self.fwd.load(Ordering::Acquire)
        }
    }

    #[inline]
    fn bump(&self, is_reverse: bool) {
        if is_reverse {
            self.rev.fetch_add(1, Ordering::Release);
        } else {
            self.fwd.fetch_add(1, Ordering::Release);
        }
    }
}

/// Node-wide sharded registry connecting sibling workers' single-writer atomic
/// counter slots to the authoring worker's session close harvest.
///
/// Always a leaf lock: never acquires any other lock while a shard mutex is
/// held. Fast-paths out with a single `Acquire` load on read/harvest paths when
/// empty (zero locks on single-worker nodes or idle sessions); registered-slot
/// teardowns (`retire_slot` / `detach_slot`) unconditionally acquire the shard
/// mutex to guarantee ABA-free exclusion with concurrent close harvests.
pub(crate) struct SessionCounterRegistry {
    active_count: AtomicUsize,
    shards: Box<[Mutex<CounterShard>; COUNTER_SHARD_COUNT]>,
    shard_dir_gen: Box<[ShardDirGen; COUNTER_SHARD_COUNT]>,
    #[cfg(test)]
    sibling_packet_probes: AtomicU64,
}

impl Default for SessionCounterRegistry {
    fn default() -> Self {
        Self {
            active_count: AtomicUsize::new(0),
            shards: Box::new(std::array::from_fn(|_| Mutex::new(CounterShard::default()))),
            shard_dir_gen: Box::new(std::array::from_fn(|_| ShardDirGen::new())),
            #[cfg(test)]
            sibling_packet_probes: AtomicU64::new(0),
        }
    }
}

#[inline]
fn shard_index(session_id: u64) -> usize {
    // Mix high 16-bit worker namespace and low 48-bit counter bits uniformly
    // across all 64 shards (64 - 58 = 6 bits).
    (session_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize
}

impl SessionCounterRegistry {
    #[inline]
    pub(crate) fn has_any(&self) -> bool {
        self.active_count.load(Ordering::Acquire) != 0
    }

    /// Lock-free `Acquire` read of the per-shard directional generation for
    /// `session_id`'s shard. Pairs with `note_dir_first_packet`'s `Release`
    /// increment so a worker that observed zero sibling packets in `is_reverse`
    /// skips shard mutex acquisition until another worker actually serves its
    /// first packet (or retires non-zero counts) in that direction.
    #[inline]
    pub(crate) fn dir_generation(&self, session_id: u64, is_reverse: bool) -> u64 {
        if session_id == 0 {
            return 0;
        }
        self.shard_dir_gen[shard_index(session_id)].load(is_reverse)
    }

    /// Cold-path `Release` bump invoked ONCE per sibling handle per direction
    /// (on packet #1 of that direction after `store_slot` / `register_slot`
    /// commits, or on `retire_slot` with non-zero directional counts).
    #[inline]
    pub(crate) fn note_dir_first_packet(&self, session_id: u64, is_reverse: bool) {
        if session_id == 0 {
            return;
        }
        self.shard_dir_gen[shard_index(session_id)].bump(is_reverse);
    }

    #[cfg(test)]
    pub(crate) fn sibling_packet_probes(&self) -> u64 {
        self.sibling_packet_probes.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn assert_uses_hot_path_seeded_hasher(&self) {
        fn pin<K, V>(_: &HashMap<K, V, HotPathSeededState>) {}
        let guard = self.shards[0]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pin(&guard.entries);
    }

    #[cfg(test)]
    pub(crate) fn retired_only_fifo_len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .retired_only_fifo
                    .len()
            })
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn shard_index_for_test(session_id: u64) -> usize {
        shard_index(session_id)
    }

    #[cfg(test)]
    pub(crate) fn active_incarnation_count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    /// Register a sibling worker's single-writer slot for `(forward_key, session_id)`.
    /// Called once per active flow per serving sibling worker (Packet #1 only).
    pub(crate) fn register_slot(
        &self,
        forward_key: SessionKey,
        session_id: u64,
        table_id: u64,
        handle: usize,
        page: Arc<WorkerCounterPage>,
        slot_offset: u16,
    ) {
        if session_id == 0 {
            return;
        }
        let key = CounterIncarnationKey {
            forward_key,
            session_id,
        };
        let mut shard = self.shards[shard_index(session_id)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let is_new = !shard.entries.contains_key(&key);
        let cleared_retired_only = {
            let entry = shard
                .entries
                .entry(key)
                .or_insert_with(|| CounterIncarnation {
                    live_slots: Vec::with_capacity(2),
                    retired: SiblingCounterSnapshot::default(),
                    retired_only_seq: 0,
                });
            let cleared = if entry.live_slots.is_empty() && entry.retired_only_seq != 0 {
                entry.retired_only_seq = 0;
                true
            } else {
                false
            };
            entry
                .live_slots
                .retain(|s| !(s.table_id == table_id && s.handle == handle));
            entry.live_slots.push(LiveSlotEntry {
                table_id,
                handle,
                page,
                slot_offset,
            });
            cleared
        };
        if is_new {
            self.active_count.fetch_add(1, Ordering::Release);
        }
        if cleared_retired_only {
            shard.retired_only_count = shard.retired_only_count.saturating_sub(1);
        }
    }

    /// Retire a sibling worker's slot when its entry is removed silently
    /// (replica expiry, replica control-close, `LocalSiblingFanout`,
    /// `LocalCloseRetirement`, purge, or replacement), folding its exact local
    /// counts into `incarnation.retired` IF the incarnation has not already
    /// been harvested and removed by the authoring worker.
    ///
    /// Unconditionally acquires the shard mutex (no `has_any()` bypass) so the
    /// caller cannot recycle its page slot onto `free_list` while a concurrent
    /// `harvest_and_remove` / `snapshot_siblings` is still reading it.
    pub(crate) fn retire_slot(
        &self,
        forward_key: &SessionKey,
        session_id: u64,
        table_id: u64,
        handle: usize,
        final_snapshot: SiblingCounterSnapshot,
    ) {
        if session_id == 0 {
            return;
        }
        let key = CounterIncarnationKey {
            forward_key: forward_key.clone(),
            session_id,
        };
        let mut shard = self.shards[shard_index(session_id)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let outcome = match shard.entries.get_mut(&key) {
            None => return, // Authoring worker already harvested and removed; do not create a zombie.
            Some(incarnation) => {
                incarnation
                    .live_slots
                    .retain(|s| !(s.table_id == table_id && s.handle == handle));
                incarnation.retired.merge_assign(final_snapshot);
                if incarnation.live_slots.is_empty() {
                    if incarnation.retired.is_empty() {
                        if incarnation.retired_only_seq != 0 {
                            incarnation.retired_only_seq = 0;
                            1u8 // remove + dec retired_only_count
                        } else {
                            2u8 // remove only
                        }
                    } else if incarnation.retired_only_seq == 0 {
                        3u8 // enter retired-only
                    } else {
                        0u8
                    }
                } else {
                    0u8
                }
            }
        };
        match outcome {
            1 => {
                shard.retired_only_count = shard.retired_only_count.saturating_sub(1);
                if shard.entries.remove(&key).is_some() {
                    self.active_count.fetch_sub(1, Ordering::Release);
                }
            }
            2 => {
                if shard.entries.remove(&key).is_some() {
                    self.active_count.fetch_sub(1, Ordering::Release);
                }
            }
            3 => {
                if shard.note_retired_only(&key) {
                    self.active_count.fetch_sub(1, Ordering::Release);
                }
            }
            _ => {}
        }
        drop(shard);
        if final_snapshot.counters.fwd_packets > 0 {
            self.note_dir_first_packet(session_id, false);
        }
        if final_snapshot.counters.rev_packets > 0 {
            self.note_dir_first_packet(session_id, true);
        }
    }

    /// Detach a worker's live slot WITHOUT folding it into `retired`.
    ///
    /// Used when:
    /// - the removing entry IS the closing owner (its counters are already on
    ///   `removed.counters` / `close_snapshot`, so folding into `retired` would
    ///   double-count);
    /// - peer-sync delete (`PeerSync`), standby stale-synced reap, RG demotion,
    ///   `refresh_in_place` origin transition, or `SessionTable::drop` tears
    ///   down a slot without expecting a local close.
    ///
    /// Unconditionally acquires the shard mutex (no `has_any()` bypass) to
    /// serialize slot recycling against any concurrent `harvest_and_remove` /
    /// `snapshot_siblings`.
    pub(crate) fn detach_slot(
        &self,
        forward_key: &SessionKey,
        session_id: u64,
        table_id: u64,
        handle: usize,
    ) {
        if session_id == 0 {
            return;
        }
        let key = CounterIncarnationKey {
            forward_key: forward_key.clone(),
            session_id,
        };
        let mut shard = self.shards[shard_index(session_id)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let outcome = match shard.entries.get_mut(&key) {
            None => return,
            Some(incarnation) => {
                incarnation
                    .live_slots
                    .retain(|s| !(s.table_id == table_id && s.handle == handle));
                if incarnation.live_slots.is_empty() {
                    if incarnation.retired.is_empty() {
                        if incarnation.retired_only_seq != 0 {
                            incarnation.retired_only_seq = 0;
                            1u8 // remove + dec retired_only_count
                        } else {
                            2u8 // remove only
                        }
                    } else if incarnation.retired_only_seq == 0 {
                        3u8 // enter retired-only
                    } else {
                        0u8
                    }
                } else {
                    0u8
                }
            }
        };
        match outcome {
            1 => {
                shard.retired_only_count = shard.retired_only_count.saturating_sub(1);
                if shard.entries.remove(&key).is_some() {
                    self.active_count.fetch_sub(1, Ordering::Release);
                }
            }
            2 => {
                if shard.entries.remove(&key).is_some() {
                    self.active_count.fetch_sub(1, Ordering::Release);
                }
            }
            3 => {
                if shard.note_retired_only(&key) {
                    self.active_count.fetch_sub(1, Ordering::Release);
                }
            }
            _ => {}
        }
    }

    /// Discard any tracked incarnation for `(forward_key, session_id)` without
    /// harvesting (used on HA RG demotion so pre-demotion retired/live counters
    /// never leak on standby or double-count against peer-synced baselines on
    /// failback).
    pub(crate) fn remove_incarnation(&self, forward_key: &SessionKey, session_id: u64) {
        if session_id == 0 || !self.has_any() {
            return;
        }
        let key = CounterIncarnationKey {
            forward_key: forward_key.clone(),
            session_id,
        };
        let mut shard = self.shards[shard_index(session_id)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(incarnation) = shard.entries.remove(&key) else {
            return;
        };
        if incarnation.live_slots.is_empty() && incarnation.retired_only_seq != 0 {
            shard.retired_only_count = shard.retired_only_count.saturating_sub(1);
        }
        self.active_count.fetch_sub(1, Ordering::Release);
    }

    /// #20295: remove a peer-deleted incarnation if no worker still holds a live
    /// slot for it (preventing peer-driven final deletes from stranding
    /// retired-only registry entries when no local close will ever harvest them).
    pub(crate) fn remove_incarnation_if_no_live_slots(
        &self,
        forward_key: &SessionKey,
        session_id: u64,
    ) {
        if session_id == 0 || !self.has_any() {
            return;
        }
        let key = CounterIncarnationKey {
            forward_key: forward_key.clone(),
            session_id,
        };
        let mut shard = self.shards[shard_index(session_id)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let should_remove = shard
            .entries
            .get(&key)
            .is_some_and(|inc| inc.live_slots.is_empty());
        if should_remove && let Some(incarnation) = shard.entries.remove(&key) {
            if incarnation.retired_only_seq != 0 {
                shard.retired_only_count = shard.retired_only_count.saturating_sub(1);
            }
            self.active_count.fetch_sub(1, Ordering::Release);
        }
    }

    /// #20075: cold-path directional packet count served by OTHER tables (or
    /// retired sibling slots) for `(forward_key, session_id)` in the requested
    /// direction (`!is_reverse => fwd_packets`, `is_reverse => rev_packets`).
    ///
    /// Strictly directional so split-RSS reverse traffic on Worker B NEVER
    /// authorizes an out-of-window forward segment or blind FIN on Worker A.
    pub(crate) fn sibling_packet_total_excluding(
        &self,
        forward_key: &SessionKey,
        session_id: u64,
        exclude_table_id: u64,
        is_reverse: bool,
    ) -> u64 {
        if session_id == 0 || !self.has_any() {
            return 0;
        }
        let key = CounterIncarnationKey {
            forward_key: forward_key.clone(),
            session_id,
        };
        #[cfg(test)]
        self.sibling_packet_probes.fetch_add(1, Ordering::Relaxed);
        let shard = self.shards[shard_index(session_id)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(inc) = shard.entries.get(&key) else {
            return 0;
        };
        let pick = |c: &SessionCounters| if is_reverse { c.rev_packets } else { c.fwd_packets };
        let mut total = pick(&inc.retired.counters);
        for slot in &inc.live_slots {
            if slot.table_id == exclude_table_id {
                continue;
            }
            let snap = slot.page.slots[slot.slot_offset as usize].snapshot();
            total = total.saturating_add(pick(&snap.counters));
        }
        total
    }

    /// Harvest ALL sibling counters (retired + still-live slots from other
    /// workers) for `(forward_key, session_id)` and remove the incarnation
    /// atomically so it can never be double-harvested or leaked.
    ///
    /// Live slots matching `(exclude_table_id, exclude_handle)` are skipped
    /// because the closing worker's own entry counters are already in hand.
    /// `active_count` is decremented ONLY AFTER all live slot snapshots
    /// complete while still holding the shard lock.
    pub(crate) fn harvest_and_remove(
        &self,
        forward_key: &SessionKey,
        session_id: u64,
        exclude_table_id: u64,
        exclude_handle: Option<usize>,
    ) -> SiblingCounterSnapshot {
        if session_id == 0 || !self.has_any() {
            return SiblingCounterSnapshot::default();
        }
        let key = CounterIncarnationKey {
            forward_key: forward_key.clone(),
            session_id,
        };
        let mut shard = self.shards[shard_index(session_id)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(incarnation) = shard.entries.remove(&key) else {
            return SiblingCounterSnapshot::default();
        };
        if incarnation.live_slots.is_empty() && incarnation.retired_only_seq != 0 {
            shard.retired_only_count = shard.retired_only_count.saturating_sub(1);
        }
        let mut total = incarnation.retired;
        for live in &incarnation.live_slots {
            if exclude_table_id != 0
                && live.table_id == exclude_table_id
                && exclude_handle.is_none_or(|h| live.handle == h)
            {
                continue;
            }
            total.merge_assign(live.page.slots[live.slot_offset as usize].snapshot());
        }
        // Decrement active_count AFTER all live slot snapshots complete (still
        // under the shard lock) so readers/retirers observe strict exclusion.
        self.active_count.fetch_sub(1, Ordering::Release);
        total
    }

    /// Non-destructive read-only snapshot of sibling counters for a live row
    /// (used by periodic BPF conntrack mirror refresh so `show security flow
    /// session` reports full multi-worker volume without consuming close state).
    pub(crate) fn snapshot_siblings(
        &self,
        forward_key: &SessionKey,
        session_id: u64,
        exclude_table_id: u64,
        exclude_handle: Option<usize>,
    ) -> SiblingCounterSnapshot {
        if session_id == 0 || !self.has_any() {
            return SiblingCounterSnapshot::default();
        }
        let key = CounterIncarnationKey {
            forward_key: forward_key.clone(),
            session_id,
        };
        #[cfg(test)]
        self.sibling_packet_probes.fetch_add(1, Ordering::Relaxed);
        let shard = self.shards[shard_index(session_id)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(incarnation) = shard.entries.get(&key) else {
            return SiblingCounterSnapshot::default();
        };
        let mut total = incarnation.retired;
        for live in &incarnation.live_slots {
            if exclude_table_id != 0
                && live.table_id == exclude_table_id
                && exclude_handle.is_none_or(|h| live.handle == h)
            {
                continue;
            }
            total.merge_assign(live.page.slots[live.slot_offset as usize].snapshot());
        }
        total
    }

    /// Clear all tracked incarnations when the shared session maps are cleared.
    pub(crate) fn clear(&self) {
        if !self.has_any() {
            return;
        }
        let mut removed = 0usize;
        for shard_lock in self.shards.iter() {
            let mut shard = shard_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            removed = removed.saturating_add(shard.entries.len());
            shard.entries.clear();
            shard.retired_only_count = 0;
            shard.retired_only_fifo.clear();
        }
        if removed > 0 {
            // Saturating reset: concurrent clear cannot underflow.
            let _ = self
                .active_count
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_sub(removed))
                });
        }
    }
}

#[cfg(test)]
pub(crate) fn worker_counter_slot_layout_for_test() -> (usize, usize) {
    (
        std::mem::size_of::<WorkerCounterSlot>(),
        std::mem::align_of::<WorkerCounterSlot>(),
    )
}

#[cfg(test)]
pub(crate) fn shard_dir_gen_layout_for_test() -> (usize, usize) {
    (
        std::mem::size_of::<ShardDirGen>(),
        std::mem::align_of::<ShardDirGen>(),
    )
}
