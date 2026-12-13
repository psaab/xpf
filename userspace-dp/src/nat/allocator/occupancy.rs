//! #16135: per-address lock-free port occupancy, split out of
//! nat/allocator.rs at b0ff071c29 (2026-10-22) as pure code motion
//! (deterministic -> occupancy, per the issue order). This module
//! owns the atomic bitmap, the monotonic keyed fresh-port probe
//! (#16011) and the FIFO recycle ring; it holds NO live-state
//! (flow map / persistent leases) and never touches the global allocator
//! mutex — the only mutex here is the per-address recycle mutex, which
//! stays innermost (allocator.rs header: global -> recycle lock order).
//! No atomic ordering, lock order or FIFO behaviour changed in that move.
//!
//! Visibility bill for this move (25 widenings, all
//! private -> pub(in crate::nat::allocator)): the absolute spelling
//! names exactly the pre-split visibility. A private item in the old
//! allocator.rs was visible to that whole file (now allocator/mod.rs
//! plus its children). Plain pub(super) in this file would mean
//! pub(in crate::nat::allocator) — pub(super) always names the
//! parent module, and this file's parent is crate::nat::allocator —
//! which is the same visibility, so it would NOT narrow here; the
//! explicit pub(in crate::nat::allocator) spelling is used anyway
//! so the intended scope is self-documenting and stays correct if
//! this file is ever moved deeper (where pub(super) WOULD then
//! silently narrow to the new parent — the nat/mod.rs:28-33 trap
//! #6988 paid for). AddressOccupancy and RecycleRing get the same
//! spelling, so nothing outside nat::allocator can name them:
//!   AddressOccupancy (struct); RecycleRing (struct)
//!   AddressOccupancy::new, offset_of, port_of, is_occupied, claim,
//!     free_recycle, free_no_recycle, reserve, claim_in_block,
//!     occupied_count
//!   AddressOccupancy fields: words, recycle, occupied,
//!     recycle_scan_pops, recycle_scan_walks, port_low, range
//!   RecycleRing::new, RecycleRing::push, RecycleRing::queue (field)
//! #[cfg(test)]-only, same spelling:
//!   AddressOccupancy::probe_word_loads, probe_claim_rmws (fields)
//! Everything else (claim_offset, free_offset, RecycleRing::is_queued /
//! mark / unmark, all FIFO/atomic internals) stays fully private to
//! this file. The motion was verified at the split commit by
//! scripts/verify-nat-allocator-split-16135.py (pinned --base/--split
//! refs; it checks that commit, not the current tree). This file has
//! since been edited (#16011, #16035), so the verbatim claim now
//! covers only the split commit.

pub(in crate::nat::allocator) use super::quarantine_tag::{
    PAT_PORT_QUARANTINE_NS, SMALL_POOL_QUARANTINE_MAX_RANGE,
};
use super::quarantine_tag::{QUARANTINE_TAG_ANY, quarantine_tag_matches, widen_quarantine_tag};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// #16011: per-boot PAT secret for RFC 6056 randomized port selection.
/// Drawn once per process via the audited OS-entropy path
/// (`hot_hash_seed::os_random_seed_u64`, never zero); stable for the
/// process lifetime so concurrent workers share one mapping. Node-local
/// only: never synced, never on the wire. HA peers draw independently —
/// synced sessions carry their explicit translated tuple, so a peer
/// never needs to reproduce another node's fresh-port choice.
static PAT_SECRET: std::sync::LazyLock<u64> =
    std::sync::LazyLock::new(crate::hot_hash_seed::os_random_seed_u64);

pub(in crate::nat::allocator) fn pat_secret() -> u64 {
    *PAT_SECRET
}

/// splitmix64 finalizer (same shape as `hot_hash_seed`): full avalanche
/// so every key/secret bit can move the selected offset.
#[inline]
pub(in crate::nat) fn pat_mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// FOLD (#16350 fold-2): probe-advance mixer. Attempt `n` folds into
/// the claim key so a rejection/exclusion advances to an unrelated
/// keyed start instead of retrying the same port. Attempt 0 is the
/// identity (callers XOR with 0-equivalent? see note) — callers pass
/// `attempt` and this returns the XOR delta; attempt 0 returns 0.
pub(in crate::nat::allocator) fn occupancy_next_probe(attempt: u64) -> u64 {
    if attempt == 0 { 0 } else { pat_mix(attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15)) }
}
/// RFC 6056 Algorithm 3/5 keyed offset: hash the flow tuple under the
/// per-boot secret, reduced modulo `range`. An observer who sees one
/// translated port learns nothing about the next flow's port without
/// the secret. `range == 0` yields 0 (callers guard range first).

#[inline]
pub(in crate::nat) fn pat_keyed_offset(secret: u64, key: u64, range: u32) -> u32 {
    if range == 0 {
        return 0;
    }
    (pat_mix(secret ^ pat_mix(key ^ 0x1601_1601_1601_1601)) % u64::from(range)) as u32
}

const SMALL_POOL_QUARANTINE_WORDS: usize = (SMALL_POOL_QUARANTINE_MAX_RANGE as usize).div_ceil(64);

/// Heap-allocated small-pool recycle + quarantine state, allocated lazily
/// ONLY when `range <= SMALL_POOL_QUARANTINE_MAX_RANGE` (`<= 256` ports) and
/// at least one port is queued (#19245).
#[derive(Debug)]
struct SmallRecycleState {
    /// FIFO tokens (`port`) for small ranges (`<= 256` ports). Bounded by
    /// `range` via `queued` dedup bitset; max 256 * 2 B = 512 B.
    queue: VecDeque<u16>,
    /// One bit per in-range offset (`range <= 256` -> 4 `u64` words = 32 B
    /// inline, zero extra heap allocation).
    queued: [u64; SMALL_POOL_QUARANTINE_WORDS],
    /// Direct-indexed per-offset monotonic free timestamp (`freed_at_ns`) for
    /// `#16035` small-pool quarantine. Lazily allocated on the first
    /// timestamped free (at most 256 * 8 B = 2 KiB); O(1) stamp updates in
    /// `push_with_tag_at`, O(1) quarantine checks in `claim_seeded_filtered_for_at`
    /// and `port_quarantined_for`.
    freed_at: Vec<u64>,
    /// #18713: direct-indexed per-offset quarantine scope tag (`(proto << 24) |
    /// hash24`; `0` = `QUARANTINE_TAG_ANY`). Lazily allocated alongside
    /// `freed_at` (at most 256 * 4 B = 1 KiB; total small-pool state <= 3.7 KiB).
    remote_tag: Vec<u32>,
}

impl SmallRecycleState {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            queued: [0u64; SMALL_POOL_QUARANTINE_WORDS],
            freed_at: Vec::new(),
            remote_tag: Vec::new(),
        }
    }

    #[inline]
    fn is_queued(&self, offset: u32) -> bool {
        let w = (offset / 64) as usize;
        match self.queued.get(w) {
            Some(word) => word & (1u64 << (offset % 64)) != 0,
            None => false,
        }
    }

    #[inline]
    fn mark(&mut self, offset: u32) {
        let w = (offset / 64) as usize;
        debug_assert!(
            w < self.queued.len(),
            "recycle offset {offset} outside the small ring's range"
        );
        if let Some(word) = self.queued.get_mut(w) {
            *word |= 1u64 << (offset % 64);
        }
    }

    #[inline]
    fn unmark(&mut self, offset: u32) {
        let w = (offset / 64) as usize;
        if let Some(word) = self.queued.get_mut(w) {
            *word &= !(1u64 << (offset % 64));
        }
    }

    #[inline]
    fn stamp_with_tag(&mut self, offset: u32, range: u32, freed_at_ns: u64, tag: u32) {
        if self.freed_at.is_empty() {
            self.freed_at = vec![0u64; range as usize];
            self.remote_tag = vec![QUARANTINE_TAG_ANY; range as usize];
        }
        let idx = offset as usize;
        debug_assert!(
            idx < self.freed_at.len(),
            "recycle offset {offset} outside the ring's range"
        );
        if let Some(ts_slot) = self.freed_at.get_mut(idx) {
            let old_ts = *ts_slot;
            let tag_slot = &mut self.remote_tag[idx];
            if old_ts != 0 && RecycleRing::quarantined(range, old_ts, freed_at_ns) {
                *ts_slot = old_ts.max(freed_at_ns);
                *tag_slot = widen_quarantine_tag(*tag_slot, tag);
            } else {
                *ts_slot = freed_at_ns;
                *tag_slot = tag;
            }
        }
    }

    #[inline]
    fn clear_stamp(&mut self, offset: u32) {
        let idx = offset as usize;
        if let Some(slot) = self.freed_at.get_mut(idx) {
            *slot = 0;
        }
        if let Some(slot) = self.remote_tag.get_mut(idx) {
            *slot = QUARANTINE_TAG_ANY;
        }
    }

    #[inline]
    fn clear_stamp_if_expired(&mut self, offset: u32, range: u32, now_ns: u64) {
        if now_ns == 0 || !RecycleRing::quarantined(range, self.freed_at_of(offset), now_ns) {
            self.clear_stamp(offset);
        }
    }

    #[inline]
    fn clear_stamp_if_expired_or_matching(
        &mut self,
        offset: u32,
        range: u32,
        query_tag: Option<u32>,
        now_ns: u64,
    ) {
        let freed_at = self.freed_at_of(offset);
        if freed_at == 0 {
            return;
        }
        if now_ns == 0
            || !RecycleRing::quarantined(range, freed_at, now_ns)
            || query_tag.is_some_and(|qt| quarantine_tag_matches(self.remote_tag_of(offset), qt))
        {
            self.clear_stamp(offset);
        }
    }

    #[inline]
    fn freed_at_of(&self, offset: u32) -> u64 {
        self.freed_at.get(offset as usize).copied().unwrap_or(0)
    }

    #[inline]
    fn remote_tag_of(&self, offset: u32) -> u32 {
        self.remote_tag
            .get(offset as usize)
            .copied()
            .unwrap_or(QUARANTINE_TAG_ANY)
    }

    /// Re-queue a token popped by the claim walk (collision retain, exclusion,
    /// or #16035 quarantine). The pop unmarked the offset only on the
    /// collision path (where `claim_offset` then failed); the retain paths
    /// `continue`d before `unmark`, so the dedup bit may or may not still be
    /// set. `mark` is idempotent, so re-mark unconditionally: a requeue that
    /// left the bit unset would let a later `free_recycle_at` push a duplicate
    /// token for the same port (#16035 fold). The original free timestamp in
    /// `freed_at[offset]` is untouched so a retained token does not restart
    /// its quarantine.
    #[inline]
    fn requeue(&mut self, port: u16, offset: u32) {
        self.mark(offset);
        self.queue.push_back(port);
    }

    #[cfg(test)]
    fn heap_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.queue.capacity() * std::mem::size_of::<u16>()
            + self.freed_at.capacity() * std::mem::size_of::<u64>()
            + self.remote_tag.capacity() * std::mem::size_of::<u32>()
    }
}

/// #7174 (M13) + #16035 + #19245: per-address small-pool FIFO recycle ring and
/// quarantine timestamp table, held under ONE per-address mutex so a small-pool
/// port holds at most ONE token and O(1) quarantine stamp.
///
/// #19245: after `#16011` replaced the monotonic fresh-port cursor with the
/// exhaustive keyed bitmap probe (`for i in 0..self.range`), large ranges
/// (`range > SMALL_POOL_QUARANTINE_MAX_RANGE`) claim every clear bit directly
/// from `AddressOccupancy::words` and never quarantine freed ports (#16035).
/// Retaining ring tokens for large ranges leaked up to `range` 16-byte tokens
/// (~1–2 MiB per address, 128x `#6812`'s 1-bit/slot budget) and turned every
/// post-warmup port free into an O(range) linear scan under both the per-address
/// `recycle` mutex and the pool-wide `live` write lock. Large ranges therefore
/// retain ZERO tokens (`state` stays `None`, 0 heap bytes) and bypass the ring
/// entirely; small ranges (`<= 256` ports) lazily box `SmallRecycleState` and
/// update/query quarantine stamps in O(1) via direct offset indexing.
#[derive(Debug)]
pub(in crate::nat::allocator) struct RecycleRing {
    state: Option<Box<SmallRecycleState>>,
    /// Port range of the owning `AddressOccupancy`. Gates ring retention and
    /// `#16035` quarantine strictly to `range <= SMALL_POOL_QUARANTINE_MAX_RANGE`.
    range: u32,
}

const _: () = assert!(std::mem::size_of::<RecycleRing>() <= 16);

impl RecycleRing {
    pub(in crate::nat::allocator) fn new(range: u32) -> Self {
        Self { state: None, range }
    }

    /// Queue a token for `port`. `offset` is `offset_of(port)`: `None` means the
    /// port is out of this address's range (a stale token — `claim` drops it on
    /// pop), which is not deduped because it owns no bit. Returns true iff a
    /// token was actually queued. Stamps `freed_at_ns = 0` (no clock);
    /// production frees use [`Self::push_at`].
    #[cfg(test)]
    pub(in crate::nat::allocator) fn push(&mut self, port: u16, offset: Option<u32>) -> bool {
        self.push_at(port, offset, 0)
    }

    /// Queue a token for `port` freed at monotonic `freed_at_ns` (#16035, test seam).
    #[cfg(test)]
    pub(in crate::nat::allocator) fn push_at(
        &mut self,
        port: u16,
        offset: Option<u32>,
        freed_at_ns: u64,
    ) -> bool {
        self.push_with_tag_at(port, offset, freed_at_ns, QUARANTINE_TAG_ANY)
    }

    /// #18713: queue a small-pool token with a scoped quarantine `tag`
    /// (per-remote for non-persistent non-TCP, protocol-wide for persistent
    /// non-TCP, or `QUARANTINE_TAG_ANY` for clock-only seams).
    pub(in crate::nat::allocator) fn push_with_tag_at(
        &mut self,
        port: u16,
        offset: Option<u32>,
        freed_at_ns: u64,
        tag: u32,
    ) -> bool {
        if self.range > SMALL_POOL_QUARANTINE_MAX_RANGE {
            return false;
        }
        let state = self
            .state
            .get_or_insert_with(|| Box::new(SmallRecycleState::new()));
        if let Some(offset) = offset {
            if freed_at_ns != 0 {
                // #16035 fold + #19245 + #18713: advance the port's quarantine
                // stamp in O(1), widening the remote tag safely if a distinct
                // unexpired hold already sits on this port.
                state.stamp_with_tag(offset, self.range, freed_at_ns, tag);
            } else {
                // #19315 + #19166: an explicitly unstamped free (`freed_at_ns == 0`,
                // e.g. unpublished rollback or generation-teardown retirement after
                // `free_offset` proved 1 -> 0 ownership) clears any stale stamp.
                state.clear_stamp(offset);
            }
            if state.is_queued(offset) {
                return false;
            }
            state.mark(offset);
        }
        state.queue.push_back(port);
        true
    }

    /// #18713: queue a small-pool token WITHOUT stamping a new quarantine
    /// (TCP release, unpublished rollback, generation teardown). Clears any
    /// expired stamp at `now_ns` while preserving an unexpired hold from an
    /// earlier distinct remote/protocol on the same port.
    pub(in crate::nat::allocator) fn push_unstamped_at(
        &mut self,
        port: u16,
        offset: Option<u32>,
        now_ns: u64,
    ) -> bool {
        if self.range > SMALL_POOL_QUARANTINE_MAX_RANGE {
            return false;
        }
        let state = self
            .state
            .get_or_insert_with(|| Box::new(SmallRecycleState::new()));
        if let Some(offset) = offset {
            state.clear_stamp_if_expired(offset, self.range, now_ns);
            if state.is_queued(offset) {
                return false;
            }
            state.mark(offset);
        }
        state.queue.push_back(port);
        true
    }

    /// #16035: is a token freed at `freed_at_ns` still quarantined at
    /// `now_ns` for a pool of `range` ports? Only small ranges
    /// quarantine (see [`PAT_PORT_QUARANTINE_NS`]), and only tokens
    /// stamped with a real free time (see the `freed_at_ns != 0`
    /// guard in the body).
    #[inline]
    pub(in crate::nat::allocator) fn quarantined(
        range: u32,
        freed_at_ns: u64,
        now_ns: u64,
    ) -> bool {
        // freed_at_ns == 0 is the "no clock" stamp (test seams and
        // clock-less internal frees via `push`/`free_recycle`): those
        // tokens carry no quarantine. Production small-pool frees go
        // through `free_recycle_with_tag_at` with a real monotonic time (> 0),
        // so the delay binds exactly where a clock exists.
        freed_at_ns != 0
            && range <= SMALL_POOL_QUARANTINE_MAX_RANGE
            && now_ns.saturating_sub(freed_at_ns) < PAT_PORT_QUARANTINE_NS
    }

    /// #18713: scope-aware quarantine check for `(stored_tag, query_tag)`.
    #[inline]
    pub(in crate::nat::allocator) fn quarantined_for(
        range: u32,
        freed_at_ns: u64,
        stored_tag: u32,
        query_tag: u32,
        now_ns: u64,
    ) -> bool {
        Self::quarantined(range, freed_at_ns, now_ns)
            && quarantine_tag_matches(stored_tag, query_tag)
    }

    /// O(1) small-pool quarantine check for `(offset, query_tag)` at `now_ns`.
    #[inline]
    pub(in crate::nat::allocator) fn is_offset_quarantined_for(
        &self,
        offset: u32,
        query_tag: u32,
        now_ns: u64,
    ) -> bool {
        let Some(state) = self.state.as_deref() else {
            return false;
        };
        Self::quarantined_for(
            self.range,
            state.freed_at_of(offset),
            state.remote_tag_of(offset),
            query_tag,
            now_ns,
        )
    }

    /// #19244 + #19406 + #18713: populate `out` with all offsets currently
    /// quarantined for `query_tag` at `now_ns` (`range <= 256`, <= 256 bits)
    /// in a single O(range) pass over the direct-indexed timestamp table.
    #[inline]
    pub(in crate::nat::allocator) fn fill_quarantined_mask(
        &self,
        now_ns: u64,
        query_tag: u32,
        out: &mut [u64; SMALL_POOL_QUARANTINE_WORDS],
    ) -> usize {
        let Some(state) = self.state.as_deref() else {
            return 0;
        };
        for (offset, &freed_at_ns) in state.freed_at.iter().enumerate() {
            if Self::quarantined_for(
                self.range,
                freed_at_ns,
                state.remote_tag_of(offset as u32),
                query_tag,
                now_ns,
            ) {
                out[offset / 64] |= 1u64 << (offset % 64);
            }
        }
        state.freed_at.len()
    }

    /// Clear `offset`'s quarantine stamp ONLY when it is already expired at
    /// `now_ns` OR matches `query_tag` (HA synced / `#8121` idle-lease import
    /// superseding a matching local hold while preserving unexpired non-matching
    /// holds, #18713).
    #[inline]
    pub(in crate::nat::allocator) fn clear_stamp_if_expired_or_matching(
        &mut self,
        offset: u32,
        query_tag: Option<u32>,
        now_ns: u64,
    ) {
        if let Some(state) = self.state.as_deref_mut() {
            state.clear_stamp_if_expired_or_matching(offset, self.range, query_tag, now_ns);
        }
    }

    /// Clear `offset`'s quarantine stamp ONLY when it is already expired at
    /// `now_ns`, preserving an unexpired foreign-remote hold across cross-remote
    /// reuse (#18713).
    #[inline]
    pub(in crate::nat::allocator) fn clear_stamp_if_expired(&mut self, offset: u32, now_ns: u64) {
        if let Some(state) = self.state.as_deref_mut() {
            state.clear_stamp_if_expired(offset, self.range, now_ns);
        }
    }

    #[cfg(test)]
    pub(in crate::nat::allocator) fn ports(&self) -> Vec<u16> {
        match self.state.as_deref() {
            Some(state) => state.queue.iter().copied().collect(),
            None => Vec::new(),
        }
    }

    #[cfg(test)]
    pub(in crate::nat::allocator) fn len(&self) -> usize {
        self.state.as_deref().map_or(0, |s| s.queue.len())
    }

    #[cfg(test)]
    pub(in crate::nat::allocator) fn heap_bytes(&self) -> usize {
        self.state
            .as_deref()
            .map_or(0, SmallRecycleState::heap_bytes)
    }
}

/// #2852 Phase 1: per-pool-address atomic occupancy for lock-free port claim.
///
/// `words` is the occupancy bitmap (bit set => that port offset is claimed);
/// a `fetch_or` CAS is the sole port-ownership arbiter and replaces the
/// pre-#2852 `owner_by_translated` map. #16011: the fresh-port probe start
/// is a per-flow keyed hash under the per-boot PAT secret (RFC 6056),
/// not a monotonic cursor. `recycle` is
/// the #3011 FIFO reuse ring — a [`RecycleRing`], which since #7174 M13 pairs
/// the queue with a per-offset "already queued" bitset so a port holds at most
/// one token — behind a per-ADDRESS mutex (never the global allocator mutex).
/// `port_low`/`range` map ports to bit offsets.
#[derive(Debug)]
pub(in crate::nat::allocator) struct AddressOccupancy {
    pub(in crate::nat::allocator) words: Vec<AtomicU64>,
    pub(in crate::nat::allocator) recycle: Mutex<RecycleRing>,
    /// #9902 F-098 + #19406: test-only attempt accounting for `claim_in_block`
    /// (deterministic block probe) and `claim_seeded_filtered_at` (keyed PAT
    /// probe). `probe_word_loads` counts bitmap words loaded;
    /// `probe_claim_rmws` counts `claim_offset` (`fetch_or`) attempts. The
    /// bound tests pin loads ≈ ceil(L/64) + 1 and RMWs ≈ 1 on dense fixtures —
    /// the architectural contract the word-skip exists to provide (per-port
    /// CAS would show RMWs ≈ occupied ports). Compiled out of production
    /// builds.
    #[cfg(test)]
    pub(in crate::nat::allocator) probe_word_loads: AtomicU64,
    #[cfg(test)]
    pub(in crate::nat::allocator) probe_claim_rmws: AtomicU64,
    /// #19406: test-only count of small-pool quarantine stamp checks during
    /// `claim_seeded_filtered_at`, pinning O(range) total checks instead of
    /// O(range * ring) quadratic scans. Compiled out of production builds.
    #[cfg(test)]
    pub(in crate::nat::allocator) probe_quarantine_checks: AtomicU64,
    /// #19245: test-only count of `self.recycle.lock()` acquisitions on
    /// production occupancy paths (`claim_seeded_filtered_at`, `free_recycle_at`,
    /// `port_quarantined`, `claim_recycled_only_at`). Non-zero on small-pool
    /// controls (`range <= SMALL_POOL_QUARANTINE_MAX_RANGE`); strictly 0 on
    /// large ranges (`range > SMALL_POOL_QUARANTINE_MAX_RANGE`), proving large
    /// pools stay completely lock-free w.r.t. the recycle mutex.
    #[cfg(test)]
    pub(in crate::nat::allocator) recycle_lock_acquisitions: AtomicU64,
    /// #7174 (M13): live count of set bits in `words`, maintained by the two
    /// (and only two) sites that transition a bit — `claim_offset` (0 -> 1) and
    /// `free_offset` (1 -> 0). `Relaxed` is sufficient: the ONE consumer that
    /// makes a decision from it reads it while holding `recycle`, and every
    /// `free_recycle` decrements it while holding the same mutex, so the value
    /// a claimer sees is exact with respect to the FIFO contents it is about to
    /// walk. See `claim`.
    pub(in crate::nat::allocator) occupied: AtomicU32,
    /// #7174 (M13): tokens popped by the recycled phase of `claim`, cumulative.
    /// This is the quantity the row is about — "allocation cost spikes after HA
    /// role churn" is a statement about how many tokens a claim walks — and it
    /// is the ONLY externally visible difference between walking a full
    /// address's FIFO and short-circuiting it, because both return `None`. A
    /// test that asserted only the return value would be satisfied by no fix at
    /// all.
    ///
    /// #9392 PROMOTED THIS OUT OF `#[cfg(test)]`. #9327 measured that the
    /// recycled phase does NOT amortize: retained tokens go to the BACK, so K
    /// out-of-band-occupied tokens ahead of F free ones cost (K+F)/F pops per
    /// claim, degrading to K+1 per claim as F -> 1 — worst exactly as an address
    /// approaches exhaustion, i.e. when the pool is busiest. What #9327 could
    /// NOT establish is whether a production pool ever reaches K-large /
    /// F-small, because the counter that would answer it was a test seam. The
    /// fixture proves the mechanism; only a running firewall can answer the
    /// reachability, and it could not be asked.
    ///
    /// COST. The increment is NOT per pop: `claim` accumulates in a local and
    /// does ONE `Relaxed` `fetch_add` after the walk, so a healthy single-pop
    /// claim pays one relaxed RMW on a line it already owns (the walk runs
    /// under `recycle`), and the pathological walk pays the same one.
    pub(in crate::nat::allocator) recycle_scan_pops: AtomicU64,
    /// #9392: recycled-phase FIFO walks — the DENOMINATOR for
    /// [`Self::recycle_scan_pops`].
    ///
    /// Counted once per walk that is actually entered, i.e. after the
    /// `occupied >= range` short-circuit, so `pops / walks` is pops per walk:
    /// ~1 when a freed token is claimable at the head (healthy) and ~K+1 under
    /// the #9327 cliff. Without it the pop count answers nothing — a large
    /// cumulative number is equally consistent with a busy pool doing cheap
    /// walks and an idle one doing pathological ones, which is exactly the
    /// reading #9392 exists to make possible.
    pub(in crate::nat::allocator) recycle_scan_walks: AtomicU64,
    pub(in crate::nat::allocator) port_low: u16,
    pub(in crate::nat::allocator) range: u32,
}

impl AddressOccupancy {
    pub(in crate::nat::allocator) fn new(port_low: u16, range: u32) -> Self {
        let nwords = (range as usize).div_ceil(64);
        let mut words = Vec::with_capacity(nwords);
        for _ in 0..nwords {
            words.push(AtomicU64::new(0));
        }
        Self {
            words,
            recycle: Mutex::new(RecycleRing::new(range)),
            #[cfg(test)]
            probe_word_loads: AtomicU64::new(0),
            #[cfg(test)]
            probe_claim_rmws: AtomicU64::new(0),
            #[cfg(test)]
            probe_quarantine_checks: AtomicU64::new(0),
            #[cfg(test)]
            recycle_lock_acquisitions: AtomicU64::new(0),
            occupied: AtomicU32::new(0),
            recycle_scan_pops: AtomicU64::new(0),
            recycle_scan_walks: AtomicU64::new(0),
            port_low,
            range,
        }
    }

    #[inline]
    pub(in crate::nat::allocator) fn offset_of(&self, port: u16) -> Option<u32> {
        if port < self.port_low {
            return None;
        }
        let off = (port - self.port_low) as u32;
        (off < self.range).then_some(off)
    }

    /// Map a bitmap `offset` back to its wire port. #5660: the offset is
    /// range-checked before the `u32 -> u16` narrowing so an out-of-range value
    /// is REJECTED (`None`) rather than silently truncated into a valid-looking
    /// but WRONG port. `offset < range` guarantees `port_low + offset <=
    /// port_high <= u16::MAX`, so the cast neither truncates nor overflows; a
    /// bare `offset as u16` would wrap (e.g. `65536 + k` -> `k`) and forge a
    /// port `port_low + k` inside the pool. Callers on the claim path already
    /// hold `offset < range`, so this returns `Some` for every legitimate claim.
    #[inline]
    pub(in crate::nat::allocator) fn port_of(&self, offset: u32) -> Option<u16> {
        if offset >= self.range {
            return None;
        }
        Some(self.port_low + offset as u16)
    }

    /// CAS-set the bit at `offset`. Returns true iff this call transitioned it
    /// 0 -> 1 (the caller now owns the port). The set bit is the ownership
    /// token: a held bit cannot be re-claimed, so no separate owner-identity
    /// check is needed, and it is ABA-safe because the bit is never cleared
    /// between a claim and its legitimate free.
    #[inline]
    fn claim_offset(&self, offset: u32) -> bool {
        let w = (offset / 64) as usize;
        let mask = 1u64 << (offset % 64);
        let won = self.words[w].fetch_or(mask, Ordering::AcqRel) & mask == 0;
        if won {
            // #7174 M13: exactly one increment per 0 -> 1 transition. The CAS
            // return value is what makes it exact — a losing racer does not
            // count the bit it did not win.
            self.occupied.fetch_add(1, Ordering::Relaxed);
        }
        won
    }

    /// Clear the bit at `offset`. Returns true iff it was set (1 -> 0).
    #[inline]
    fn free_offset(&self, offset: u32) -> bool {
        let w = (offset / 64) as usize;
        let mask = 1u64 << (offset % 64);
        let freed = self.words[w].fetch_and(!mask, Ordering::Release) & mask != 0;
        if freed {
            // #7174 M13: exactly one decrement per 1 -> 0 transition.
            self.occupied.fetch_sub(1, Ordering::Relaxed);
        }
        freed
    }

    #[inline]
    pub(in crate::nat::allocator) fn is_occupied(&self, offset: u32) -> bool {
        let w = (offset / 64) as usize;
        let mask = 1u64 << (offset % 64);
        self.words[w].load(Ordering::Acquire) & mask != 0
    }

    /// Atomically claim a specific external port on this address (used by
    /// RFC 6887 PCP `MAP`/`PREFER_FAILURE` and HA PCP lease sync), honoring
    /// `#16035`/`#18713` small-pool quarantine when `query_tag` is `Some` and
    /// `now_ns != 0`. Returns `true` iff `port` is within
    /// `[port_low, port_low + range)`, not quarantined, and this call
    /// transitioned its occupancy bit 0 -> 1.
    #[inline]
    pub(in crate::nat::allocator) fn claim_specific_port_at(
        &self,
        port: u16,
        now_ns: u64,
        query_tag: Option<u32>,
    ) -> bool {
        if self.range == 0 || port < self.port_low {
            return false;
        }
        let offset = (port - self.port_low) as u32;
        if offset >= self.range {
            return false;
        }
        if let Some(tag) =
            query_tag.filter(|_| self.range <= SMALL_POOL_QUARANTINE_MAX_RANGE && now_ns != 0)
        {
            let mut recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());
            if recycle.is_offset_quarantined_for(offset, tag, now_ns) {
                return false;
            }
            if self.claim_offset(offset) {
                recycle.clear_stamp_if_expired(offset, now_ns);
                return true;
            }
            return false;
        }
        self.claim_offset(offset)
    }

    /// Claim a free port for `key` (the caller's flow tuple fold):
    /// RFC 6056 keyed start, then a bounded forward probe over at most
    /// `range` distinct offsets, then the FIFO recycle ring (#3011,
    /// retain-on-collision 062-10). Lock-free w.r.t. the global
    /// allocator mutex (it takes only the per-address recycle mutex,
    /// and only once the fresh probe is spent). Returns the claimed
    /// PORT, or None when this address is genuinely full.
    ///
    /// #16011: the pre-fix claim handed out fresh offsets in ascending
    /// CAS order from a shared monotonic cursor, so an observer of one
    /// translated port could predict the next. The keyed start makes
    /// each flow's first candidate unpredictable without the per-boot
    /// secret; the forward probe is bounded (`range` probes, each
    /// offset tried at most once) and fail-closed (None only after
    /// every offset was tried or the address is provably full).
    pub(in crate::nat::allocator) fn claim(&self, key: u64) -> Option<u16> {
        self.claim_at(key, 0)
    }

    /// [`Self::claim`] at monotonic `now_ns` (#16035 quarantine clock).
    pub(in crate::nat::allocator) fn claim_at(&self, key: u64, now_ns: u64) -> Option<u16> {
        self.claim_filtered_for_at(key, &|_| false, now_ns, Some(QUARANTINE_TAG_ANY))
    }
    /// Claim with caller exclusions applied DURING the probe.
    pub(in crate::nat::allocator) fn claim_filtered(
        &self,
        key: u64,
        excluded: &dyn Fn(u32) -> bool,
    ) -> Option<u16> {
        self.claim_filtered_for_at(key, excluded, 0, Some(QUARANTINE_TAG_ANY))
    }

    /// [`Self::claim_filtered`] at monotonic `now_ns` (#16035, test seam).
    #[cfg(test)]
    pub(in crate::nat::allocator) fn claim_filtered_at(
        &self,
        key: u64,
        excluded: &dyn Fn(u32) -> bool,
        now_ns: u64,
    ) -> Option<u16> {
        self.claim_seeded_filtered_for_at(
            key,
            pat_secret(),
            excluded,
            now_ns,
            Some(QUARANTINE_TAG_ANY),
        )
    }

    /// [`Self::claim_filtered_at`] scoped to `query_tag` (`None` = exempt, e.g.
    /// TCP or large pool; lock-free bitmap probe, #18713).
    pub(in crate::nat::allocator) fn claim_filtered_for_at(
        &self,
        key: u64,
        excluded: &dyn Fn(u32) -> bool,
        now_ns: u64,
        query_tag: Option<u32>,
    ) -> Option<u16> {
        self.claim_seeded_filtered_for_at(key, pat_secret(), excluded, now_ns, query_tag)
    }

    /// Seed-pinned core of [`Self::claim`] for deterministic tests.
    pub(in crate::nat::allocator) fn claim_seeded(&self, key: u64, secret: u64) -> Option<u16> {
        self.claim_seeded_filtered(key, secret, &|_| false)
    }

    /// Seed-pinned core of [`Self::claim_filtered`] for deterministic tests.
    pub(in crate::nat::allocator) fn claim_seeded_filtered(
        &self,
        key: u64,
        secret: u64,
        excluded: &dyn Fn(u32) -> bool,
    ) -> Option<u16> {
        self.claim_seeded_filtered_for_at(key, secret, excluded, 0, Some(QUARANTINE_TAG_ANY))
    }

    /// Mask out-of-segment bits in bitmap word `w` for closed offset interval
    /// `[seg_start, seg_end]` as occupied (1), leaving only in-segment bits
    /// potentially 0 (free). Shared by `claim_seeded_filtered_at` (#19406) and
    /// `claim_in_block_from` (#9902 F-098).
    #[inline]
    fn mask_segment_word(
        mut word: u64,
        w: usize,
        first_word: usize,
        last_word: usize,
        seg_start: u32,
        seg_end: u32,
    ) -> u64 {
        if w == first_word {
            let lead = seg_start % 64;
            if lead != 0 {
                word |= (1u64 << lead) - 1;
            }
        }
        if w == last_word {
            let tail = seg_end % 64;
            if tail != 63 {
                word |= !((1u64 << (tail + 1)) - 1);
            }
        }
        word
    }

    /// Seed-pinned core of [`Self::claim_filtered_at`] for deterministic tests.
    ///
    /// #19406: uses `#9902` F-098 64-bit word-skipping in exact `#16011`
    /// wrap-around order (`[start, range - 1]`, then `[0, start - 1]`). Each
    /// spanned word is loaded ONCE with `Ordering::Acquire`, out-of-segment
    /// bits are masked as occupied, full (`!word == 0`) words are skipped in
    /// O(1), and only zero (free) bits are visited via `trailing_zeros()`.
    /// `excluded(offset)` is invoked ONLY on candidate free bits (never on
    /// already-occupied bits), and `claim_offset(offset)` (`fetch_or` RMW) is
    /// issued ONLY after bitmap-free, `!excluded`, and small-range quarantine
    /// checks pass.
    #[cfg(test)]
    pub(in crate::nat::allocator) fn claim_seeded_filtered_at(
        &self,
        key: u64,
        secret: u64,
        excluded: &dyn Fn(u32) -> bool,
        now_ns: u64,
    ) -> Option<u16> {
        self.claim_seeded_filtered_for_at(key, secret, excluded, now_ns, Some(QUARANTINE_TAG_ANY))
    }

    /// Scope-aware core of [`Self::claim_filtered_for_at`] (#18713).
    pub(in crate::nat::allocator) fn claim_seeded_filtered_for_at(
        &self,
        key: u64,
        secret: u64,
        excluded: &dyn Fn(u32) -> bool,
        now_ns: u64,
        query_tag: Option<u32>,
    ) -> Option<u16> {
        if self.range == 0 {
            return None;
        }
        if self.occupied.load(Ordering::Relaxed) >= self.range {
            return None;
        }
        let start = pat_keyed_offset(secret, key, self.range);
        let (segments, seg_count) = if start == 0 {
            ([(0u32, self.range - 1), (0, 0)], 1usize)
        } else {
            ([(start, self.range - 1), (0, start - 1)], 2usize)
        };
        // #19245 + #19406 + #18713: large ranges (`range > SMALL_POOL_QUARANTINE_MAX_RANGE`)
        // and exempt callers (`query_tag == None`, e.g. TCP) never quarantine
        // and word-skip the atomic bitmap completely lock-free.
        let Some(query_tag) = query_tag.filter(|_| self.range <= SMALL_POOL_QUARANTINE_MAX_RANGE)
        else {
            for &(seg_start, seg_end) in &segments[..seg_count] {
                let first_word = (seg_start / 64) as usize;
                let last_word = (seg_end / 64) as usize;
                for w in first_word..=last_word {
                    let word = self.words[w].load(Ordering::Acquire);
                    #[cfg(test)]
                    self.probe_word_loads.fetch_add(1, Ordering::Relaxed);
                    let masked =
                        Self::mask_segment_word(word, w, first_word, last_word, seg_start, seg_end);
                    let mut pending = !masked;
                    while pending != 0 {
                        let bit = pending.trailing_zeros();
                        pending &= pending - 1;
                        let offset = w as u32 * 64 + bit;
                        if excluded(offset) {
                            continue;
                        }
                        #[cfg(test)]
                        self.probe_claim_rmws.fetch_add(1, Ordering::Relaxed);
                        if self.claim_offset(offset) {
                            return self.port_of(offset);
                        }
                        if self.occupied.load(Ordering::Relaxed) >= self.range {
                            return None;
                        }
                    }
                }
            }
            return None;
        };

        // #16035 + #19244 + #19406: small ranges (`<= 256` ports) word-skip
        // occupied and quarantined bits using 32-byte inline `[u64; 4]`
        // stack bitsets (zero heap allocation).
        //
        // Concurrency invariant:
        // - `excluded(offset)` is invoked ONLY on candidate free, non-
        //   quarantined bits and NEVER while holding `self.recycle` (holding
        //   `recycle` across peer-probing `excluded` violates `live -> recycle`
        //   and causes an ABBA deadlock, #19244).
        // - The authoritative `recycle.is_offset_quarantined(offset, now_ns)`,
        //   `self.claim_offset(offset)`, and `recycle.clear_stamp(offset)` stay
        //   atomic under ONE `self.recycle` lock acquisition, matching
        //   `free_recycle_at` (which clears the bit and stamps quarantine under
        //   `self.recycle`) so a concurrent release cannot race between the
        //   quarantine check and the claim CAS.
        // - `skip_quarantined` is lazily populated in ONE O(range) pass on the
        //   first quarantined hit and ORed directly into each 64-bit word, so
        //   all remaining quarantined bits are skipped in registers with zero
        //   mutex acquisitions, zero `excluded` calls, and zero `fetch_or` RMWs.
        // - `evaluated_mask` tracks which offsets had `excluded` evaluated so
        //   the recycled phase never claims a port freed concurrently after its
        //   word was scanned without first checking `excluded` unlocked.
        let mut evaluated_mask = [0u64; SMALL_POOL_QUARANTINE_WORDS];
        let mut excluded_mask = [0u64; SMALL_POOL_QUARANTINE_WORDS];
        let mut skip_quarantined = [0u64; SMALL_POOL_QUARANTINE_WORDS];
        let mut quarantine_loaded = false;
        for &(seg_start, seg_end) in &segments[..seg_count] {
            let first_word = (seg_start / 64) as usize;
            let last_word = (seg_end / 64) as usize;
            for w in first_word..=last_word {
                let word = self.words[w].load(Ordering::Acquire);
                #[cfg(test)]
                self.probe_word_loads.fetch_add(1, Ordering::Relaxed);
                let masked = Self::mask_segment_word(
                    word | skip_quarantined[w],
                    w,
                    first_word,
                    last_word,
                    seg_start,
                    seg_end,
                );
                let mut pending = !masked;
                while pending != 0 {
                    let bit_idx = pending.trailing_zeros();
                    pending &= pending - 1;
                    let bit = 1u64 << bit_idx;
                    let offset = w as u32 * 64 + bit_idx;
                    evaluated_mask[w] |= bit;
                    if excluded(offset) {
                        excluded_mask[w] |= bit;
                        continue;
                    }
                    #[cfg(test)]
                    self.recycle_lock_acquisitions
                        .fetch_add(1, Ordering::Relaxed);
                    let mut recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());
                    #[cfg(test)]
                    self.probe_quarantine_checks.fetch_add(1, Ordering::Relaxed);
                    if recycle.is_offset_quarantined_for(offset, query_tag, now_ns) {
                        if !quarantine_loaded {
                            quarantine_loaded = true;
                            let checked = recycle.fill_quarantined_mask(
                                now_ns,
                                query_tag,
                                &mut skip_quarantined,
                            );
                            #[cfg(test)]
                            self.probe_quarantine_checks
                                .fetch_add(checked as u64, Ordering::Relaxed);
                            #[cfg(not(test))]
                            let _ = checked;
                        } else {
                            skip_quarantined[w] |= bit;
                        }
                        pending &= !skip_quarantined[w];
                        continue;
                    }
                    #[cfg(test)]
                    self.probe_claim_rmws.fetch_add(1, Ordering::Relaxed);
                    if self.claim_offset(offset) {
                        recycle.clear_stamp_if_expired(offset, now_ns);
                        return self.port_of(offset);
                    }
                    drop(recycle);
                    if self.occupied.load(Ordering::Relaxed) >= self.range {
                        return None;
                    }
                }
            }
        }

        // Recycled phase (small ranges only): FIFO drain (oldest-freed first).
        // A popped port whose bit is already set collided with an out-of-band
        // occupant and is RETAINED (re-queued at the back), never discarded
        // (062-10). The retain buffer allocates lazily only on an actual
        // collision.
        if self.occupied.load(Ordering::Relaxed) >= self.range {
            return None;
        }
        #[cfg(test)]
        self.recycle_lock_acquisitions
            .fetch_add(1, Ordering::Relaxed);
        let mut recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());

        // #7174 (M13): an address with EVERY port occupied cannot yield a claim,
        // so do not walk the FIFO to discover that.
        //
        // This is the pathology the row is actually about. Retained tokens go to
        // the BACK (`push` below), so K out-of-band-reserved tokens queued ahead
        // of F free ones migrate behind them.
        //
        // #9327 CORRECTS WHAT THIS PARAGRAPH USED TO CLAIM. It said the K cost
        // is paid "ONCE" and "the HA-churn spike amortizes itself". It is not
        // once. Pushing the retained tokens to the back buys exactly F cheap
        // claims before the K reserved tokens are at the head again, so a full
        // cycle costs K+F pops for F claims:
        //
        //	amortized pops per claim = (K + F) / F
        //
        // which is O(K/F), and at F=1 it does not amortize at all. Measured on
        // this tree (`recycle_amortization_9327`), pops per claim in steady
        // state:
        //
        //	K=15, F=1 -> [16, 16]                    <- every claim pays K+1
        //	K=12, F=4 -> [13, 1, 1, 1, 13, 1, 1, 1]  <- (12+4)/4 = 4, not 12-once
        //
        // F is the count of FREE tokens on the ring, so F shrinks toward 1 as
        // an address approaches exhaustion — the cost is worst exactly when the
        // pool is busiest. K is bounded by the range, so the near-exhaustion
        // worst case is O(range) pops per claim.
        //
        // The correction matters because this paragraph is the stated reason
        // the walk is unbounded, and it is the wrong reason. The RIGHT reason
        // to leave it unbounded is the next one, which is unaffected: a bare
        // scan budget cannot distinguish "scanned enough" from "genuinely
        // full", and answering `None` on budget exhaustion turns a slow
        // allocation into a spuriously dropped NAT translation. That argument
        // stands on its own and does not need the amortization claim.
        //
        // What DOES amortize away is only the fully EXHAUSTED address: with the
        // free tokens gone the FIFO is K reserved tokens and nothing else, so
        // every claim popped all K, retained all K, allocated a K-element
        // retain buffer, and returned None. `None` is the correct answer there,
        // so nothing self-corrected: O(K) per FAILED claim, for as long as
        // callers kept trying that address. That is what the short-circuit
        // below fixes, and it is a strictly narrower case than the one the old
        // wording implied was covered.
        //
        // The test is EXACT rather than a budget, which is what makes it safe.
        // The earlier analysis on #7174 rejected a bare scan budget because
        // `None` on budget exhaustion is read by callers as "this address is
        // full", turning a slow allocation into a spuriously dropped NAT
        // translation — a budget needs a way to tell "scanned enough" from
        // "genuinely full". `occupied == range` IS that discriminator: every
        // set bit is an offset < range, so the equality holds iff no port is
        // free. And it is exact with respect to the FIFO this claimer is about
        // to walk, not merely a hint, because `free_recycle` decrements the
        // counter and queues the token under THIS mutex: a free that has not
        // yet taken the lock has not pushed a token either, so a full scan
        // would miss it identically.
        if self.occupied.load(Ordering::Relaxed) >= self.range {
            return None;
        }

        let mut retained: Vec<(u16, u32)> = Vec::new();
        let mut unevaluated_free = [0u64; SMALL_POOL_QUARANTINE_WORDS];
        let mut claimed = None;
        // #9392: one walk, counted once. This is the denominator, and it is
        // incremented AFTER the `occupied >= range` short-circuit above on
        // purpose — a short-circuited claim walks nothing, so folding it in
        // would drag the pops-per-walk ratio toward zero and hide the cliff the
        // ratio exists to expose.
        self.recycle_scan_walks.fetch_add(1, Ordering::Relaxed);
        let mut pops = 0u64;
        #[cfg(test)]
        let mut qchecks = 0u64;
        if let Some(state) = recycle.state.as_deref_mut() {
            while let Some(port) = state.queue.pop_front() {
                pops += 1;
                // An out-of-range (stale) port yields None and is DROPPED: it
                // owns no bit, so it was never marked and there is nothing to
                // unmark.
                if let Some(offset) = self.offset_of(port) {
                    let w = (offset / 64) as usize;
                    let bit = 1u64 << (offset % 64);
                    // FOLD (#16350 fold-3) + #19244 + #19406: consult the
                    // precomputed `excluded_mask` instead of calling
                    // `excluded(offset)` while holding `self.recycle`.
                    if (excluded_mask[w] & bit) != 0 {
                        retained.push((port, offset));
                        continue;
                    }
                    // #16035: a small-pool token still inside its minimum
                    // reuse delay is retained with its ORIGINAL free time
                    // (untouched in `state.freed_at[offset]`), never claimed
                    // and never dropped.
                    #[cfg(test)]
                    {
                        qchecks += 1;
                    }
                    if RecycleRing::quarantined_for(
                        self.range,
                        state.freed_at_of(offset),
                        state.remote_tag_of(offset),
                        query_tag,
                        now_ns,
                    ) {
                        retained.push((port, offset));
                        continue;
                    }
                    // #19406: avoid a `fetch_or` RMW on an already-occupied
                    // collision token, and never claim a port that skipped
                    // `excluded(offset)` during the keyed probe without
                    // evaluating `excluded` unlocked first (#19244).
                    if self.is_occupied(offset) {
                        retained.push((port, offset));
                        continue;
                    }
                    if (evaluated_mask[w] & bit) == 0 {
                        unevaluated_free[w] |= bit;
                        retained.push((port, offset));
                        continue;
                    }
                    state.unmark(offset);
                    #[cfg(test)]
                    self.probe_claim_rmws.fetch_add(1, Ordering::Relaxed);
                    if self.claim_offset(offset) {
                        state.clear_stamp_if_expired(offset, self.range, now_ns);
                        claimed = Some(port);
                        break;
                    }
                    // Occupied: retained so a transient collision cannot
                    // shrink the pool (062-10).
                    retained.push((port, offset));
                }
            }
            for (port, offset) in retained {
                state.requeue(port, offset);
            }
        }
        #[cfg(test)]
        if qchecks != 0 {
            self.probe_quarantine_checks
                .fetch_add(qchecks, Ordering::Relaxed);
        }
        // #9392: ONE relaxed RMW for the whole walk rather than one per pop.
        // `pops == 0` still stores, because the store is unconditional in the
        // walks counter above and a walk that popped nothing (an empty FIFO) is
        // a real observation — pops/walks == 0 says "the recycled phase ran and
        // found nothing to recycle", which is a different reading from a walk
        // that never happened.
        self.recycle_scan_pops.fetch_add(pops, Ordering::Relaxed);
        drop(recycle);
        if claimed.is_some() {
            return claimed;
        }

        // #19406 + #19244: concurrent-free race fallback. Any port that was
        // occupied (or quarantined) during the keyed probe and became free +
        // unquarantined before the recycled walk is evaluated unlocked here
        // and claimed atomically under `self.recycle`.
        for (w, &mask) in unevaluated_free.iter().enumerate() {
            let mut pending = mask;
            while pending != 0 {
                let bit_idx = pending.trailing_zeros();
                pending &= pending - 1;
                let offset = w as u32 * 64 + bit_idx;
                if excluded(offset) {
                    continue;
                }
                #[cfg(test)]
                self.recycle_lock_acquisitions
                    .fetch_add(1, Ordering::Relaxed);
                let mut recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());
                #[cfg(test)]
                self.probe_quarantine_checks.fetch_add(1, Ordering::Relaxed);
                if recycle.is_offset_quarantined_for(offset, query_tag, now_ns) {
                    continue;
                }
                #[cfg(test)]
                self.probe_claim_rmws.fetch_add(1, Ordering::Relaxed);
                if self.claim_offset(offset) {
                    recycle.clear_stamp_if_expired(offset, now_ns);
                    return self.port_of(offset);
                }
            }
        }
        None
    }

    /// Test-only: ONLY the recycled phase (FIFO drain with retain).
    /// #16011: production claims probe the bitmap first; fixtures that
    /// measure the ring's retain/scan cost drive this phase directly.
    #[cfg(test)]
    pub(in crate::nat::allocator) fn claim_recycled_only(&self) -> Option<u16> {
        self.claim_recycled_only_at(0)
    }

    /// Test-only recycled phase at monotonic `now_ns` (#16035).
    #[cfg(test)]
    pub(in crate::nat::allocator) fn claim_recycled_only_at(&self, now_ns: u64) -> Option<u16> {
        self.recycle_lock_acquisitions
            .fetch_add(1, Ordering::Relaxed);
        let mut recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());
        if self.occupied.load(Ordering::Relaxed) >= self.range {
            return None;
        }
        let mut retained: Vec<(u16, u32)> = Vec::new();
        let mut claimed = None;
        self.recycle_scan_walks.fetch_add(1, Ordering::Relaxed);
        let mut pops = 0u64;
        if let Some(state) = recycle.state.as_deref_mut() {
            while let Some(port) = state.queue.pop_front() {
                pops += 1;
                if let Some(offset) = self.offset_of(port) {
                    if RecycleRing::quarantined(self.range, state.freed_at_of(offset), now_ns) {
                        retained.push((port, offset));
                        continue;
                    }
                    state.unmark(offset);
                    if self.claim_offset(offset) {
                        state.clear_stamp(offset);
                        claimed = Some(port);
                        break;
                    }
                    retained.push((port, offset));
                }
            }
            for (port, offset) in retained {
                state.requeue(port, offset);
            }
        }
        self.recycle_scan_pops.fetch_add(pops, Ordering::Relaxed);
        claimed
    }

    /// Free `port`, pushing it onto the small-pool FIFO recycle ring
    /// (push_back) when `range <= SMALL_POOL_QUARANTINE_MAX_RANGE`, or
    /// clearing the occupancy bit lock-free on large ranges (#19245).
    /// Returns true iff the bit was set.
    /// Stamps the token at time 0; production frees use
    /// [`Self::free_recycle_at`] so #16035 can age small-pool tokens.
    #[cfg(test)]
    pub(in crate::nat::allocator) fn free_recycle(&self, port: u16) -> bool {
        self.free_recycle_at(port, 0)
    }

    /// Free `port` at monotonic `now_ns`, stamping its recycle token with the
    /// free time on small ranges (#16035). On large ranges
    /// (`range > SMALL_POOL_QUARANTINE_MAX_RANGE`), clears the occupancy bit
    /// lock-free without touching `self.recycle` (#19245): `#16011` claims
    /// directly from the atomic bitmap and `#16035` does not quarantine large
    /// ranges, keeping free O(1) and per-slot memory strictly at `#6812`'s
    /// 1 bit/slot occupancy bitmap. Returns true iff the bit was set.
    #[cfg(test)]
    pub(in crate::nat::allocator) fn free_recycle_at(&self, port: u16, now_ns: u64) -> bool {
        self.free_recycle_with_tag_at(port, now_ns, QUARANTINE_TAG_ANY)
    }

    /// #18713: free `port` at monotonic `now_ns` with scoped quarantine `tag`
    /// on small ranges (`<= 256`). Lock-free on large ranges (`> 256`).
    pub(in crate::nat::allocator) fn free_recycle_with_tag_at(
        &self,
        port: u16,
        now_ns: u64,
        tag: u32,
    ) -> bool {
        let Some(offset) = self.offset_of(port) else {
            return false;
        };
        if self.range > SMALL_POOL_QUARANTINE_MAX_RANGE {
            return self.free_offset(offset);
        }
        // #7174 (M13) + #16035: on small ranges the bit clear and token/stamp
        // update happen under ONE acquisition of the recycle mutex.
        #[cfg(test)]
        self.recycle_lock_acquisitions
            .fetch_add(1, Ordering::Relaxed);
        let mut recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());
        if !self.free_offset(offset) {
            return false;
        }
        recycle.push_with_tag_at(port, Some(offset), now_ns, tag);
        true
    }

    /// #18713: free `port` without stamping a new quarantine (TCP release,
    /// unpublished rollback, generation teardown). Clears expired stamps at
    /// `now_ns` while preserving unexpired holds from other remotes/protocols.
    /// Lock-free on large ranges (`> 256`).
    pub(in crate::nat::allocator) fn free_unstamped_at(&self, port: u16, now_ns: u64) -> bool {
        let Some(offset) = self.offset_of(port) else {
            return false;
        };
        if self.range > SMALL_POOL_QUARANTINE_MAX_RANGE {
            return self.free_offset(offset);
        }
        #[cfg(test)]
        self.recycle_lock_acquisitions
            .fetch_add(1, Ordering::Relaxed);
        let mut recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());
        if !self.free_offset(offset) {
            return false;
        }
        recycle.push_unstamped_at(port, Some(offset), now_ns);
        true
    }

    /// Free `port` WITHOUT recycling it. Returns true iff the bit was set.
    ///
    /// Test-only out-of-band clear (`debug_clear_owner`): models an owner
    /// outside the flow table releasing its bit. Production frees go
    /// through `free_recycle` (#14625: deterministic ports included).
    pub(in crate::nat::allocator) fn free_no_recycle(&self, port: u16) -> bool {
        match self.offset_of(port) {
            Some(offset) => self.free_offset(offset),
            None => false,
        }
    }

    /// Reserve a SPECIFIC port (CAS-set its exact bit). Returns true iff the
    /// bit transitioned 0 -> 1 (the caller now owns it); false when the port
    /// is out of range or already owned (do-not-steal).
    pub(in crate::nat::allocator) fn reserve(&self, port: u16) -> bool {
        match self.offset_of(port) {
            Some(offset) => self.claim_offset(offset),
            None => false,
        }
    }

    /// #18713: atomically reserve `port` for an HA synced (or `#8121`
    /// idle-lease) import and, on small ranges (`<= 256`), clear any stale
    /// local quarantine stamp that is expired at `now_ns` OR matches
    /// `query_tag` (`Some(qt)` where `quarantine_tag_matches(stored, qt)`).
    /// Unexpired non-matching holds (e.g. UDP-R1 across a synced TCP or UDP-R2
    /// import) are preserved. Large ranges (`> 256`) stay 100% lock-free.
    pub(in crate::nat::allocator) fn reserve_clearing_matching_quarantine(
        &self,
        port: u16,
        query_tag: Option<u32>,
        now_ns: u64,
    ) -> bool {
        let Some(offset) = self.offset_of(port) else {
            return false;
        };
        if self.range > SMALL_POOL_QUARANTINE_MAX_RANGE {
            return self.claim_offset(offset);
        }
        #[cfg(test)]
        self.recycle_lock_acquisitions
            .fetch_add(1, Ordering::Relaxed);
        let mut recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());
        if !self.claim_offset(offset) {
            return false;
        }
        recycle.clear_stamp_if_expired_or_matching(offset, query_tag, now_ns);
        true
    }

    /// #18713: atomically check local small-pool quarantine and reserve `port`
    /// under ONE `self.recycle` acquisition (closing check-then-reserve TOCTOU
    /// with concurrent `free_persistent_lease_port_at`). Large ranges (`> 256`)
    /// and exempt callers (`query_tag == None`, e.g. TCP) stay 100% lock-free.
    pub(in crate::nat::allocator) fn reserve_enforcing_quarantine(
        &self,
        port: u16,
        query_tag: Option<u32>,
        now_ns: u64,
    ) -> bool {
        let Some(offset) = self.offset_of(port) else {
            return false;
        };
        let Some(qt) = query_tag else {
            return self.claim_offset(offset);
        };
        if self.range > SMALL_POOL_QUARANTINE_MAX_RANGE {
            return self.claim_offset(offset);
        }
        #[cfg(test)]
        self.recycle_lock_acquisitions
            .fetch_add(1, Ordering::Relaxed);
        let recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());
        if recycle.is_offset_quarantined_for(offset, qt, now_ns) {
            return false;
        }
        self.claim_offset(offset)
    }

    /// Claim a free port in the CLOSED interval `[start_port, end_port]`
    /// (#9902 F-098): the word-skipping probe both deterministic-CGNAT arms use
    /// for a subscriber's block.
    ///
    /// The word-skip is preserved: one load per spanned word, all-ones
    /// words skipped, first zero bit named with `trailing_zeros` and
    /// claimed directly (lowest-free ascending).
    ///
    /// #16011 scope note: deterministic CGNAT is NOT randomized. Its
    /// ports are a documented pure function of the subscriber (block
    /// derivation / BIB reproducibility), so predictability there is the
    /// operator-configured contract, not the RFC 6056 defect. The keyed
    /// fix applies to round-robin PAT (`claim`), interface PAT and
    /// `try_next_port`, where no reproducibility contract exists.
    ///
    /// EDGES. Block sizes are arbitrary positive integers
    /// (compiler_nat_source.rs validates `> 0` and `<= range` only), so a block
    /// need not align to 64-bit words: out-of-block bits in the first and last
    /// word are masked as occupied (never claimed), including the both-edges-
    /// in-one-word case.
    ///
    /// FORWARD PROGRESS. Tried candidates are masked out of the LOCAL word copy
    /// and a word is never reloaded within one call, so each in-block bit is
    /// tried at most once per call — the finite forward scan the naive loop had.
    /// A lost CAS means a racer owns the bit now; move on.
    ///
    /// RACES. There is no coherent full-block snapshot: a bit freed concurrently
    /// inside a skipped all-ones word may be passed over (a later free port is
    /// claimed instead, or a full block is reported while a free exists). Still
    /// correct — every claimed port was free and is won by exactly one claimer.
    /// Lock-free w.r.t. the global allocator mutex (same as the naive loop).
    pub(in crate::nat::allocator) fn claim_in_block(
        &self,
        start_port: u16,
        end_port: u16,
    ) -> Option<u16> {
        // Unkeyed continuation probe (callers resuming past a rejected
        // candidate): ascending from `start_port`, no rotation.
        self.claim_in_block_from(start_port, end_port)
    }

    /// Ascending word-skip scan of `[seg_start_port, seg_end_port]`.
    fn claim_in_block_from(&self, seg_start_port: u16, seg_end_port: u16) -> Option<u16> {
        let start = self.offset_of(seg_start_port)?;
        let end = self.offset_of(seg_end_port)?;
        if start > end {
            return None;
        }
        let first_word = (start / 64) as usize;
        let last_word = (end / 64) as usize;
        for w in first_word..=last_word {
            let word = self.words[w].load(Ordering::Acquire);
            #[cfg(test)]
            self.probe_word_loads.fetch_add(1, Ordering::Relaxed);
            let masked = Self::mask_segment_word(word, w, first_word, last_word, start, end);
            let mut pending = !masked;
            while pending != 0 {
                let bit = pending.trailing_zeros();
                pending &= pending - 1;
                let offset = w as u32 * 64 + bit;
                #[cfg(test)]
                self.probe_claim_rmws.fetch_add(1, Ordering::Relaxed);
                if self.claim_offset(offset) {
                    return self.port_of(offset);
                }
            }
        }
        None
    }

    /// Count of currently-occupied ports on this address (popcount over the
    /// bitmap). Cold path (snapshot / tests only).
    ///
    /// Deliberately NOT read from the `occupied` counter (#7174 M13): the
    /// popcount is derived from the bitmap itself, so it stays an INDEPENDENT
    /// oracle for the counter rather than a second name for it. A test asserts
    /// the two agree after a workload; if they ever diverge, that assertion is
    /// the thing that can see it.
    pub(in crate::nat::allocator) fn occupied_count(&self) -> usize {
        self.words
            .iter()
            .map(|w| w.load(Ordering::Relaxed).count_ones() as usize)
            .sum()
    }

    /// #16035 fold + #19245: is `port`'s queued token still quarantined at
    /// `now_ns`? Used by tests and clock-only checks (wildcard `QUARANTINE_TAG_ANY`).
    #[cfg(test)]
    pub(in crate::nat::allocator) fn port_quarantined(&self, port: u16, now_ns: u64) -> bool {
        self.port_quarantined_for(port, QUARANTINE_TAG_ANY, now_ns)
    }

    /// #18713: scope-aware O(1) small-pool quarantine check for `(port, query_tag)`
    /// at `now_ns`. Lock-free immediate `false` on large ranges (`> 256`).
    pub(in crate::nat::allocator) fn port_quarantined_for(
        &self,
        port: u16,
        query_tag: u32,
        now_ns: u64,
    ) -> bool {
        if self.range > SMALL_POOL_QUARANTINE_MAX_RANGE {
            return false;
        }
        let Some(offset) = self.offset_of(port) else {
            return false;
        };
        #[cfg(test)]
        self.recycle_lock_acquisitions
            .fetch_add(1, Ordering::Relaxed);
        let recycle = self.recycle.lock().unwrap_or_else(|e| e.into_inner());
        recycle.is_offset_quarantined_for(offset, query_tag, now_ns)
    }
}
