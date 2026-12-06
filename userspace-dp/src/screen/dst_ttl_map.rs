//! Fixed-capacity, O(1), zero-allocation-on-packet-path per-`(dst_ip, dst_port)`
//! TTL map for SYN-cookie activation and SYN-flood alarm cadence (#19242).
//!
//! ## Why this exists (#19242)
//!
//! `#14635` scoped SYN-cookie activation (`syn_cookie_active_per_dst`) and
//! enforce-mode alarm cadence (`syn_alarm_last_emit_per_dst`) per
//! `(dst_ip, dst_port)` using un-preallocated `FxHashMap<(IpAddr, u16), u64>`
//! tables capped at 4096 entries, calling `.retain(|_, v| *v > now_secs)` on
//! every over-threshold flood SYN (and on every alarm-band miss). Under a
//! spoofed SYN spray across 4096 destinations, `retain()` walked all 8192
//! hashbrown buckets (~256 KiB, well outside L1d) on EVERY flood SYN and grew
//! the map on the packet path, violating both the `zone.rs` zero-allocation
//! contract and the `#6239` ban on per-packet `HashMap::retain`.
//!
//! ## Data-structure physics
//!
//! Every entry written to a given table shares the SAME fixed TTL
//! (`SynCookieCodec::EPOCH_SECS = 64s` for cookie activation; `1s` for alarm
//! cadence) derived from monotonic `now_secs`. Therefore, an intrusive
//! doubly-linked list ordered by `until_secs` keeps the **minimum-expiry entry
//! at `head` at all times**:
//!
//! - **Lookup (`is_active`)**: keyed open-addressed lookup in a 32 KiB
//!   L1d-resident `buckets: Box<[u32; 8192]>` table (<= 50% load factor,
//!   19-bit inline hash fingerprint, fixed array so LLVM elides slice bounds
//!   checks). Zero heap allocations, zero writes, expected <= 1.5 probes.
//! - **Hot-path refresh (existing key, same `until_secs`)**: 1 bucket hit + 1
//!   slab read -> immediate return with **zero writes and zero list pointer
//!   mutations**.
//! - **Expiry check at capacity (`len == 4096`)**: ONE comparison against
//!   `slots[head].until_secs <= now_secs`.
//!   - If `head` is NOT expired, **no entry in the table is expired** ->
//!     return `false` in O(1) with zero scan and zero writes.
//!   - If `head` IS expired, unlink `head`, remove its old key via
//!     tombstone-free backward-shift deletion (Knuth Algorithm R — runs 100%
//!     inside the 32 KiB `buckets` array without touching `slots`), reuse that
//!     exact slot for the new key, append to `tail`, and insert into `buckets`.
//! - **Lazy RSS on idle zones (#18792)**: `buckets` is allocated via
//!   `Box::new_zeroed()` and `slots` via `Box::new_uninit()` (`[MaybeUninit<DstTtlSlot>; 4096]`),
//!   so constructing a table for an idle zone does NOT write non-zero sentinels
//!   across 32 physical 4 KiB pages (128 KiB). Pages in `slots` fault in only
//!   as distinct flooded `(dst_ip, dst_port)` keys are actually inserted.
//! - **Zero tombstones, zero rehashes, zero packet-path allocations**: both
//!   backing arrays are fixed-size `Box` allocations created once at profile
//!   install (`Option`-gated so zones without SYN-cookie or reachable alarm
//!   thresholds allocate 0 bytes). Keyed with `HotPathSeededState` (per-boot
//!   CSPRNG seed, #2364/#12989) so remote senders cannot construct colliding
//!   `(dst_ip, dst_port)` probe chains.

use std::hash::{BuildHasher, Hasher};
use std::mem::MaybeUninit;
use std::net::IpAddr;

use crate::hot_hash_seed::HotPathSeededState;

/// Maximum live `(dst_ip, dst_port)` entries tracked per zone (#14635, #19242).
pub(super) const SYN_PER_DST_CAP: usize = 4096;

/// Open-addressed bucket table length (2x capacity => load factor <= 0.50).
const SYN_PER_DST_BUCKETS: usize = SYN_PER_DST_CAP * 2;
const BUCKET_MASK: usize = SYN_PER_DST_BUCKETS - 1;
const SLOT_NONE: u16 = u16::MAX;

// Packed `u32` bucket layout (0 == EMPTY):
//   bit  31     : occupied flag (always 1 for live buckets)
//   bits 25..31 : 6-bit secondary hash tag
//   bits 13..25 : 12-bit slot index (0..4096)
//   bits  0..13 : 13-bit natural home bucket (0..8192)
// Together, `home` (13 bits) + `tag` (6 bits) provide a 19-bit inline hash
// fingerprint checked before ever dereferencing `slots[]` (false-match rate
// 2^-19), while `home` enables tombstone-free backward-shift deletion without
// reading `slots[]`.
const OCCUPIED_BIT: u32 = 1 << 31;
const HOME_MASK: u32 = BUCKET_MASK as u32;
const SLOT_SHIFT: u32 = 13;
const SLOT_MASK: u32 = (SYN_PER_DST_CAP - 1) as u32;
const TAG_SHIFT: u32 = 25;
const TAG_MASK: u32 = 0x3F;
const HASH_MATCH_MASK: u32 = OCCUPIED_BIT | (TAG_MASK << TAG_SHIFT) | HOME_MASK;

/// Fixed 32-byte, 32-byte-aligned slab record (exact half cache line, guaranteed
/// never to straddle a 64-byte cache-line boundary, zero `Drop` glue).
#[repr(align(32))]
#[derive(Clone, Copy)]
struct DstTtlSlot {
    until_secs: u64,
    key: (IpAddr, u16),
    prev: u16,
    next: u16,
}

// Compile-time layout and bit-packing invariants.
const _: () = assert!(SYN_PER_DST_CAP == 4096);
const _: () = assert!(SYN_PER_DST_BUCKETS == SYN_PER_DST_CAP * 2);
const _: () = assert!(SYN_PER_DST_BUCKETS.is_power_of_two());
const _: () = assert!(SYN_PER_DST_CAP <= (SLOT_MASK as usize) + 1);
const _: () = assert!((SYN_PER_DST_CAP as u32) < (SLOT_NONE as u32));
const _: () = assert!((BUCKET_MASK as u32) == HOME_MASK);
const _: () = assert!(((SLOT_MASK << SLOT_SHIFT) & HOME_MASK) == 0);
const _: () = assert!(((TAG_MASK << TAG_SHIFT) & (SLOT_MASK << SLOT_SHIFT)) == 0);
const _: () = assert!(((TAG_MASK << TAG_SHIFT) & OCCUPIED_BIT) == 0);
const _: () = assert!(std::mem::size_of::<DstTtlSlot>() == 32);
const _: () = assert!(std::mem::align_of::<DstTtlSlot>() == 32);

#[inline(always)]
fn bucket_pack(home: usize, slot_idx: u16, tag: u32) -> u32 {
    OCCUPIED_BIT
        | ((tag & TAG_MASK) << TAG_SHIFT)
        | ((u32::from(slot_idx) & SLOT_MASK) << SLOT_SHIFT)
        | ((home as u32) & HOME_MASK)
}

#[inline(always)]
fn bucket_hash_bits(home: usize, tag: u32) -> u32 {
    OCCUPIED_BIT | ((tag & TAG_MASK) << TAG_SHIFT) | ((home as u32) & HOME_MASK)
}

#[inline(always)]
fn bucket_home(bucket: u32) -> usize {
    (bucket & HOME_MASK) as usize
}

#[inline(always)]
fn bucket_slot(bucket: u32) -> usize {
    ((bucket >> SLOT_SHIFT) & SLOT_MASK) as usize
}

/// Fixed-capacity O(1) per-`(dst_ip, dst_port)` expiry table.
///
/// Initialization invariant: `slots[0..len]` are ALWAYS initialized via
/// `MaybeUninit::write` before `len` is incremented, and no occupied bucket,
/// `head`, `tail`, `prev`, or `next` ever references an index `>= len` (other
/// than the `SLOT_NONE` sentinel, which is always checked before indexing).
/// `DstTtlSlot` is `Copy` (no `Drop` glue), so `clear()` safely resets `len`
/// to `0` without touching `slots`.
pub(super) struct BoundedDstTtlMap {
    /// 8192 × 4 B = 32 KiB L1d-resident open-addressed bucket index.
    buckets: Box<[u32; SYN_PER_DST_BUCKETS]>,
    /// 4096 × 32 B = 128 KiB lazily faulted fixed slot slab (`0..len` init).
    slots: Box<[MaybeUninit<DstTtlSlot>; SYN_PER_DST_CAP]>,
    /// Number of occupied and initialized slots (`0..=SYN_PER_DST_CAP`).
    len: usize,
    /// Slot with the earliest `until_secs` (`SLOT_NONE` when `len == 0`).
    head: u16,
    /// Slot with the latest `until_secs` (`SLOT_NONE` when `len == 0`).
    tail: u16,
    /// Per-boot CSPRNG hash seed (#2364/#12989).
    seed: u64,
    #[cfg(test)]
    last_probe_steps: usize,
}

impl BoundedDstTtlMap {
    /// Allocate a fresh empty table seeded from the process hot-path secret.
    pub(super) fn new() -> Self {
        Self::with_seed(crate::hot_hash_seed::hot_path_hash_seed())
    }

    pub(super) fn with_seed(seed: u64) -> Self {
        // SAFETY: all-zero bit pattern is valid for `[u32; SYN_PER_DST_BUCKETS]`
        // and represents every bucket as `EMPTY = 0` without dirtying pages via
        // user-space writes when the allocator backs large zeroed allocations.
        let buckets = unsafe { Box::<[u32; SYN_PER_DST_BUCKETS]>::new_zeroed().assume_init() };
        // SAFETY: `[MaybeUninit<DstTtlSlot>; SYN_PER_DST_CAP]` has no validity
        // invariant, so assuming the outer array wrapper initialized leaves all
        // 4096 element slots uninitialized and avoids faulting 32 physical 4 KiB
        // pages on idle zones (#18792).
        let slots = unsafe {
            Box::<[MaybeUninit<DstTtlSlot>; SYN_PER_DST_CAP]>::new_uninit().assume_init()
        };
        Self {
            buckets,
            slots,
            len: 0,
            head: SLOT_NONE,
            tail: SLOT_NONE,
            seed,
            #[cfg(test)]
            last_probe_steps: 0,
        }
    }

    #[inline(always)]
    fn slot(&self, idx: u16) -> &DstTtlSlot {
        let i = idx as usize;
        debug_assert!(
            i < self.len,
            "slot index {i} out of initialized range {}",
            self.len
        );
        // SAFETY: `self.slots[0..self.len]` are initialized before `self.len`
        // advances and before any bucket or list link can reference `idx`.
        unsafe { self.slots[i].assume_init_ref() }
    }

    #[inline(always)]
    fn slot_mut(&mut self, idx: u16) -> &mut DstTtlSlot {
        let i = idx as usize;
        debug_assert!(
            i < self.len,
            "slot index {i} out of initialized range {}",
            self.len
        );
        // SAFETY: `self.slots[0..self.len]` are initialized before `self.len`
        // advances and before any bucket or list link can reference `idx`.
        unsafe { self.slots[i].assume_init_mut() }
    }

    /// True when no entry has been inserted since construction or `clear()`.
    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Reset to empty in place, preserving the pre-allocated backing slabs.
    pub(super) fn clear(&mut self) {
        if self.len > 0 {
            self.buckets.fill(0);
            self.len = 0;
            self.head = SLOT_NONE;
            self.tail = SLOT_NONE;
        }
        #[cfg(test)]
        {
            self.last_probe_steps = 0;
        }
    }

    /// Read-only O(1) liveness check: true iff `key` is present with
    /// `until_secs > now_secs`.
    #[inline]
    pub(super) fn is_active(&self, key: &(IpAddr, u16), now_secs: u64) -> bool {
        let (_, _, found, _, _) = self.probe_key(key);
        found.is_some_and(|slot_idx| self.slot(slot_idx).until_secs > now_secs)
    }

    /// Insert or refresh `key` with expiry `until_secs` (`now_secs` is used to
    /// test whether the oldest entry `head` is expired when the table is at
    /// capacity). Returns `true` if `key` is stored/updated, `false` if the
    /// table is full of live unexpired entries (`slots[head].until_secs > now_secs`).
    #[inline]
    pub(super) fn upsert(&mut self, key: (IpAddr, u16), now_secs: u64, until_secs: u64) -> bool {
        let (home, tag, found, empty_idx, steps) = self.probe_key(&key);
        #[cfg(test)]
        {
            self.last_probe_steps = steps;
        }
        let _ = steps;
        if let Some(slot_idx) = found {
            let old_until = self.slot(slot_idx).until_secs;
            if old_until == until_secs {
                // Fast path: key already carries this exact expiry; avoid
                // dirtying the slot or list tail cache lines.
                return true;
            }
            self.slot_mut(slot_idx).until_secs = until_secs;
            self.reposition_after_update(slot_idx, old_until, until_secs);
            return true;
        }
        self.insert_new_key(key, home, tag, empty_idx, now_secs, until_secs)
    }

    /// Activate `key` until `until_secs` ONLY if it is currently inactive
    /// (absent or `until_secs <= now_secs`). Returns `true` iff `key`
    /// transitioned from inactive -> active (inserted, refreshed from expired,
    /// or reclaimed an expired `head` slot). Returns `false` if `key` is
    /// already active OR if the table is full of live entries (suppressing
    /// alarm storms at capacity).
    #[inline]
    pub(super) fn activate_if_inactive(
        &mut self,
        key: (IpAddr, u16),
        now_secs: u64,
        until_secs: u64,
    ) -> bool {
        let (home, tag, found, empty_idx, steps) = self.probe_key(&key);
        #[cfg(test)]
        {
            self.last_probe_steps = steps;
        }
        let _ = steps;
        if let Some(slot_idx) = found {
            let old_until = self.slot(slot_idx).until_secs;
            if old_until > now_secs {
                return false;
            }
            self.slot_mut(slot_idx).until_secs = until_secs;
            self.reposition_after_update(slot_idx, old_until, until_secs);
            return true;
        }
        self.insert_new_key(key, home, tag, empty_idx, now_secs, until_secs)
    }

    #[inline]
    fn insert_new_key(
        &mut self,
        key: (IpAddr, u16),
        home: usize,
        tag: u32,
        empty_idx: usize,
        now_secs: u64,
        until_secs: u64,
    ) -> bool {
        if self.len < SYN_PER_DST_CAP {
            let slot_idx = self.len as u16;
            self.slots[slot_idx as usize].write(DstTtlSlot {
                until_secs,
                key,
                prev: SLOT_NONE,
                next: SLOT_NONE,
            });
            self.len += 1;
            self.insert_into_list(slot_idx, until_secs);
            self.buckets[empty_idx] = bucket_pack(home, slot_idx, tag);
            return true;
        }

        // At capacity: because all entries share a fixed TTL under monotonic
        // `now_secs`, `head` holds the minimum `until_secs` across all 4096
        // entries. A single comparison decides whether any expired slot exists.
        let head_idx = self.head;
        debug_assert_ne!(head_idx, SLOT_NONE, "full table must have a head slot");
        if head_idx == SLOT_NONE || self.slot(head_idx).until_secs > now_secs {
            return false;
        }

        let old_key = self.slot(head_idx).key;
        let rm_steps = self.remove_bucket_for_slot(&old_key, head_idx);
        self.unlink(head_idx);
        {
            let s = self.slot_mut(head_idx);
            s.key = key;
            s.until_secs = until_secs;
        }
        self.insert_into_list(head_idx, until_secs);
        let ins_steps = self.insert_bucket(home, head_idx, tag);
        #[cfg(test)]
        {
            self.last_probe_steps += rm_steps + ins_steps;
        }
        let _ = (rm_steps, ins_steps);
        true
    }

    #[inline]
    fn hash_key(&self, key: &(IpAddr, u16)) -> u64 {
        let mut h = HotPathSeededState::new(self.seed).build_hasher();
        match key.0 {
            IpAddr::V4(v4) => {
                h.write_u8(4);
                h.write_u32(u32::from_ne_bytes(v4.octets()));
            }
            IpAddr::V6(v6) => {
                h.write_u8(6);
                let octets = v6.octets();
                h.write_u64(u64::from_ne_bytes([
                    octets[0], octets[1], octets[2], octets[3], octets[4], octets[5], octets[6],
                    octets[7],
                ]));
                h.write_u64(u64::from_ne_bytes([
                    octets[8], octets[9], octets[10], octets[11], octets[12], octets[13],
                    octets[14], octets[15],
                ]));
            }
        }
        h.write_u16(key.1);
        h.finish()
    }

    #[inline]
    fn probe_key(&self, key: &(IpAddr, u16)) -> (usize, u32, Option<u16>, usize, usize) {
        let hash = self.hash_key(key);
        let home = (hash as usize) & BUCKET_MASK;
        let tag = ((hash >> 13) as u32) & TAG_MASK;
        let expected = bucket_hash_bits(home, tag);
        let mut idx = home;
        let mut steps = 0usize;
        loop {
            steps += 1;
            let b = self.buckets[idx];
            if b == 0 {
                return (home, tag, None, idx, steps);
            }
            if (b & HASH_MATCH_MASK) == expected {
                let slot_idx = bucket_slot(b) as u16;
                if self.slot(slot_idx).key == *key {
                    return (home, tag, Some(slot_idx), idx, steps);
                }
            }
            idx = (idx + 1) & BUCKET_MASK;
        }
    }

    #[inline]
    fn insert_bucket(&mut self, home: usize, slot_idx: u16, tag: u32) -> usize {
        let packed = bucket_pack(home, slot_idx, tag);
        let mut idx = home;
        let mut steps = 0usize;
        loop {
            steps += 1;
            if self.buckets[idx] == 0 {
                self.buckets[idx] = packed;
                return steps;
            }
            idx = (idx + 1) & BUCKET_MASK;
        }
    }

    /// Tombstone-free backward-shift deletion (Knuth Algorithm R). Runs
    /// entirely inside the 32 KiB `buckets` array with zero `slots[]` reads.
    #[inline]
    fn remove_bucket_for_slot(&mut self, old_key: &(IpAddr, u16), slot_idx: u16) -> usize {
        let hash = self.hash_key(old_key);
        let home = (hash as usize) & BUCKET_MASK;
        let mut hole = home;
        let mut steps = 0usize;
        loop {
            steps += 1;
            let b = self.buckets[hole];
            debug_assert_ne!(b, 0, "evicted head slot must exist in bucket table");
            if b == 0 {
                return steps;
            }
            if bucket_slot(b) == slot_idx as usize {
                break;
            }
            hole = (hole + 1) & BUCKET_MASK;
        }
        let mut cur = (hole + 1) & BUCKET_MASK;
        loop {
            steps += 1;
            let b = self.buckets[cur];
            if b == 0 {
                self.buckets[hole] = 0;
                return steps;
            }
            let b_home = bucket_home(b);
            let dist_hole = hole.wrapping_sub(b_home) & BUCKET_MASK;
            let dist_cur = cur.wrapping_sub(b_home) & BUCKET_MASK;
            if dist_hole < dist_cur {
                self.buckets[hole] = b;
                hole = cur;
            }
            cur = (cur + 1) & BUCKET_MASK;
        }
    }

    #[inline]
    fn insert_into_list(&mut self, slot_idx: u16, until_secs: u64) {
        if self.tail == SLOT_NONE || until_secs >= self.slot(self.tail).until_secs {
            // Normal monotonic fast path: O(1) append to tail.
            self.push_tail(slot_idx);
        } else if until_secs <= self.slot(self.head).until_secs {
            // Backward clock earlier than head: O(1) prepend to head.
            self.push_head(slot_idx);
        } else {
            // Interior non-monotonic timestamp (test clock jump): preserve
            // strict non-decreasing expiry order across the list.
            self.insert_sorted_cold(slot_idx, until_secs);
        }
    }

    #[inline]
    fn reposition_after_update(&mut self, slot_idx: u16, old_until: u64, new_until: u64) {
        if new_until > old_until {
            if self.tail == slot_idx {
                return;
            }
            if new_until >= self.slot(self.tail).until_secs {
                self.unlink(slot_idx);
                self.push_tail(slot_idx);
            } else {
                self.reposition_sorted_cold(slot_idx, new_until);
            }
        } else {
            if self.head == slot_idx {
                return;
            }
            if new_until <= self.slot(self.head).until_secs {
                self.unlink(slot_idx);
                self.push_head(slot_idx);
            } else {
                self.reposition_sorted_cold(slot_idx, new_until);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn reposition_sorted_cold(&mut self, slot_idx: u16, until_secs: u64) {
        self.unlink(slot_idx);
        self.insert_sorted_cold(slot_idx, until_secs);
    }

    #[cold]
    #[inline(never)]
    fn insert_sorted_cold(&mut self, slot_idx: u16, until_secs: u64) {
        let mut cur = self.tail;
        while cur != SLOT_NONE && self.slot(cur).until_secs > until_secs {
            cur = self.slot(cur).prev;
        }
        if cur == SLOT_NONE {
            self.push_head(slot_idx);
        } else if cur == self.tail {
            self.push_tail(slot_idx);
        } else {
            let next = self.slot(cur).next;
            {
                let s = self.slot_mut(slot_idx);
                s.prev = cur;
                s.next = next;
            }
            self.slot_mut(cur).next = slot_idx;
            self.slot_mut(next).prev = slot_idx;
        }
    }

    #[inline]
    fn push_tail(&mut self, slot_idx: u16) {
        let prev_tail = self.tail;
        {
            let s = self.slot_mut(slot_idx);
            s.prev = prev_tail;
            s.next = SLOT_NONE;
        }
        if prev_tail != SLOT_NONE {
            self.slot_mut(prev_tail).next = slot_idx;
        } else {
            self.head = slot_idx;
        }
        self.tail = slot_idx;
    }

    #[inline]
    fn push_head(&mut self, slot_idx: u16) {
        let prev_head = self.head;
        {
            let s = self.slot_mut(slot_idx);
            s.prev = SLOT_NONE;
            s.next = prev_head;
        }
        if prev_head != SLOT_NONE {
            self.slot_mut(prev_head).prev = slot_idx;
        } else {
            self.tail = slot_idx;
        }
        self.head = slot_idx;
    }

    #[inline]
    fn unlink(&mut self, slot_idx: u16) {
        let (prev, next) = {
            let s = self.slot(slot_idx);
            (s.prev, s.next)
        };
        if prev != SLOT_NONE {
            self.slot_mut(prev).next = next;
        } else {
            self.head = next;
        }
        if next != SLOT_NONE {
            self.slot_mut(next).prev = prev;
        } else {
            self.tail = prev;
        }
        let s = self.slot_mut(slot_idx);
        s.prev = SLOT_NONE;
        s.next = SLOT_NONE;
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.len
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    pub(super) fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    #[cfg(test)]
    pub(super) fn backing_ptrs(&self) -> (usize, usize) {
        (self.buckets.as_ptr() as usize, self.slots.as_ptr() as usize)
    }

    #[cfg(test)]
    pub(super) fn last_probe_steps(&self) -> usize {
        self.last_probe_steps
    }

    #[cfg(test)]
    pub(super) fn home_bucket_for_test(&self, key: &(IpAddr, u16)) -> usize {
        (self.hash_key(key) as usize) & BUCKET_MASK
    }

    #[cfg(test)]
    pub(super) fn assert_invariants(&self) {
        assert_eq!(self.buckets.len(), SYN_PER_DST_BUCKETS);
        assert_eq!(self.slots.len(), SYN_PER_DST_CAP);
        assert!(self.len <= SYN_PER_DST_CAP);

        // Verify bucket table occupancy and lookup reachability for every entry.
        let mut occupied = 0usize;
        let mut seen_slots = vec![false; SYN_PER_DST_CAP];
        for (idx, &b) in self.buckets.iter().enumerate() {
            if b == 0 {
                continue;
            }
            occupied += 1;
            assert_ne!(b & OCCUPIED_BIT, 0);
            let slot_idx = bucket_slot(b);
            assert!(slot_idx < self.len);
            assert!(
                !seen_slots[slot_idx],
                "duplicate bucket for slot {slot_idx}"
            );
            seen_slots[slot_idx] = true;
            let key = self.slot(slot_idx as u16).key;
            let hash = self.hash_key(&key);
            let expected_home = (hash as usize) & BUCKET_MASK;
            assert_eq!(bucket_home(b), expected_home);
            let (_, _, found, found_idx, _) = self.probe_key(&key);
            assert_eq!(found, Some(slot_idx as u16));
            assert_eq!(found_idx, idx);
        }
        assert_eq!(occupied, self.len);

        // Verify intrusive doubly-linked list structure and monotonic ordering.
        if self.len == 0 {
            assert_eq!(self.head, SLOT_NONE);
            assert_eq!(self.tail, SLOT_NONE);
            return;
        }
        assert_ne!(self.head, SLOT_NONE);
        assert_ne!(self.tail, SLOT_NONE);
        assert_eq!(self.slot(self.head).prev, SLOT_NONE);
        assert_eq!(self.slot(self.tail).next, SLOT_NONE);

        let mut cur = self.head;
        let mut prev = SLOT_NONE;
        let mut prev_until = 0u64;
        let mut count = 0usize;
        while cur != SLOT_NONE {
            count += 1;
            assert!(count <= self.len, "cycle in expiry list");
            let slot = *self.slot(cur);
            assert_eq!(slot.prev, prev);
            assert!(
                slot.until_secs >= prev_until,
                "expiry list out of order: {} < {}",
                slot.until_secs,
                prev_until
            );
            prev_until = slot.until_secs;
            prev = cur;
            cur = slot.next;
        }
        assert_eq!(prev, self.tail);
        assert_eq!(count, self.len);
    }
}
