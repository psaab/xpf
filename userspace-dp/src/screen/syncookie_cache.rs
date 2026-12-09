//! Lock-free, cache-line-aligned node-shared SYN-cookie validated-client cache (#19241).
//!
//! Why this exists:
//! When a client solves a SYN-cookie challenge on worker A, the dataplane replies
//! with a TCP RST (`ECONNRESET`), forcing the client application to call `connect()`
//! again on a NEW ephemeral source port. Under 4-tuple TCP RSS hashing, that
//! reconnect SYN lands on a different RX queue / worker B with probability `(N-1)/N`.
//! Sharing the validated-client whitelist across all workers of a node lets worker B
//! admit the reconnect SYN (`SynCookieBypass`) immediately instead of challenging
//! and resetting the client again.
//!
//! Hardware & concurrency design (`docs/engineering-standards-hpc.md`):
//! - **Zero mutexes, zero `RwLock`, zero heap allocations on lookup/insert.**
//! - **Wait-free bounded reads (`contains_valid`)**: on hits and misses of live
//!   entries, `contains_valid` executes ONLY atomic loads (Shared MESI state across
//!   all cores, zero RMW instructions, zero cache-line invalidations).
//! - **Two-cache-line (`128 B`, `align(64)`) slots** with a per-slot seqlock (`seq`)
//!   and a 40-bit SipHash fingerprint + flags + `dst_port` on Cache Line 0, so
//!   non-matching ways reject on Cache Line 0 without touching Cache Line 1.
//! - **Zero torn reads** of 128-bit IPv6 addresses, 128-bit zone tags, `profile_gen`,
//!   and `expires_secs` under the C++11/Rust seqlock fence-to-fence protocol (all
//!   payload fields are `AtomicU64`; zero `unsafe`).
//! - **Zero global hot-path counters**: eviction age uses a per-set cache-line-padded
//!   `clock` touched ONLY by `insert()`, never by `contains_valid()`, and `len()` is
//!   test-only and derived by scanning the bounded 4096-slot table.
//! - **O(1) clear & key rotation**: `CacheKeyState` holds `(k0, k1, clear_gen)` under
//!   its own cache-line-aligned seqlock; bumping `clear_gen` invalidates every prior
//!   slot in O(1) without racing with concurrent inserts.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering, fence};

use rustc_hash::FxHashMap;

use super::packet::ScreenProfile;
use super::syncookie::{SipHash24, SynCookieClientKey, SynCookieCodec, SynCookieZoneTag};

pub(super) const SYN_COOKIE_VALIDATED_CACHE_CAPACITY: usize = 4096;
pub(super) const SYN_COOKIE_VALIDATED_CACHE_WAYS: usize = 4;
const SYN_COOKIE_VALIDATED_CACHE_TTL_SECS: u64 = SynCookieCodec::EPOCH_SECS;

const DEFAULT_HASH_K0: u64 = 0x0706_0504_0302_0100;
const DEFAULT_HASH_K1: u64 = 0x0f0e_0d0c_0b0a_0908;

/// Bounded spin budget when observing an active writer's odd seqlock count.
/// A slot write is 11 relaxed `AtomicU64::store`s + 1 release store (~5 ns),
/// so 64 spins covers normal contention without ever blocking on a preempted
/// writer (fail-closed miss on reader; skip/retry on writer).
const MAX_SEQ_SPINS: usize = 64;
const MAX_INSERT_ATTEMPTS: usize = 8;

/// Bit layout of `SynCookieValidatedSlot::meta_and_fp`:
/// - bit 0: `occupied`
/// - bit 1: `src_is_v6`
/// - bit 2: `dst_is_v6`
/// - bits 8..24: `dst_port` (`u16`)
/// - bits 24..64: high 40 bits of the 64-bit keyed SipHash (independent of the
///   low set-index bits for fast CL0 miss rejection).
const META_OCCUPIED: u64 = 1 << 0;
const META_SRC_V6: u64 = 1 << 1;
const META_DST_V6: u64 = 1 << 2;
const META_DST_PORT_SHIFT: u32 = 8;
const META_FP_SHIFT: u32 = 24;

#[inline]
fn encode_ip(ip: IpAddr) -> (bool, u64, u64) {
    match ip {
        IpAddr::V4(v4) => (false, u64::from(u32::from_ne_bytes(v4.octets())), 0),
        IpAddr::V6(v6) => {
            let bytes = v6.octets();
            let lo = u64::from_ne_bytes(bytes[0..8].try_into().expect("fixed slice"));
            let hi = u64::from_ne_bytes(bytes[8..16].try_into().expect("fixed slice"));
            (true, lo, hi)
        }
    }
}

#[derive(Clone, Copy)]
struct EncodedKey {
    zone_tag_lo: u64,
    zone_tag_hi: u64,
    profile_gen: u64,
    src_is_v6: bool,
    dst_is_v6: bool,
    src_ip_lo: u64,
    src_ip_hi: u64,
    dst_ip_lo: u64,
    dst_ip_hi: u64,
    dst_port: u16,
}

impl EncodedKey {
    #[inline]
    fn new(zone_tag: SynCookieZoneTag, profile_gen: u64, client: SynCookieClientKey) -> Self {
        let (src_is_v6, src_ip_lo, src_ip_hi) = encode_ip(client.src_ip);
        let (dst_is_v6, dst_ip_lo, dst_ip_hi) = encode_ip(client.dst_ip);
        Self {
            zone_tag_lo: zone_tag[0],
            zone_tag_hi: zone_tag[1],
            profile_gen,
            src_is_v6,
            dst_is_v6,
            src_ip_lo,
            src_ip_hi,
            dst_ip_lo,
            dst_ip_hi,
            dst_port: client.dst_port,
        }
    }

    #[inline]
    fn meta(&self, key_hash: u64) -> u64 {
        let mut m = META_OCCUPIED;
        if self.src_is_v6 {
            m |= META_SRC_V6;
        }
        if self.dst_is_v6 {
            m |= META_DST_V6;
        }
        m |= u64::from(self.dst_port) << META_DST_PORT_SHIFT;
        m |= (key_hash >> 24) << META_FP_SHIFT;
        m
    }
}

/// Cache-line-aligned seqlock header for hash keys and O(1) clear generation.
#[repr(C, align(64))]
struct CacheKeyState {
    seq: AtomicU64,
    k0: AtomicU64,
    k1: AtomicU64,
    /// Monotonically incremented on every key change or clear; always `>= 1` so
    /// zero-initialized slots (`clear_gen == 0`) are empty by construction.
    clear_gen: AtomicU64,
    /// `0` when no master key is active, `1` when a master key has seeded `(k0, k1)`.
    key_present: AtomicU64,
    /// Highest coordinator `ForwardingState::publish_epoch` applied (`0` when
    /// driven standalone without a coordinator). Prevents a lagging worker from
    /// regressing keys or wiping entries installed under a newer publish epoch.
    min_epoch: AtomicU64,
    _pad: [u64; 2],
}

impl CacheKeyState {
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            k0: AtomicU64::new(DEFAULT_HASH_K0),
            k1: AtomicU64::new(DEFAULT_HASH_K1),
            clear_gen: AtomicU64::new(1),
            key_present: AtomicU64::new(0),
            min_epoch: AtomicU64::new(0),
            _pad: [0; 2],
        }
    }

    #[inline]
    fn try_load_hot(&self) -> Option<(u64, u64, u64)> {
        for _ in 0..MAX_SEQ_SPINS {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let k0 = self.k0.load(Ordering::Relaxed);
            let k1 = self.k1.load(Ordering::Relaxed);
            let clear_gen = self.clear_gen.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == s1 {
                return Some((k0, k1, clear_gen));
            }
        }
        None
    }

    #[inline]
    fn load_hot(&self) -> (u64, u64, u64) {
        loop {
            if let Some(state) = self.try_load_hot() {
                return state;
            }
        }
    }

    #[inline]
    fn try_load_full(&self) -> Option<(u64, u64, u64, bool, u64)> {
        for _ in 0..MAX_SEQ_SPINS {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let k0 = self.k0.load(Ordering::Relaxed);
            let k1 = self.k1.load(Ordering::Relaxed);
            let clear_gen = self.clear_gen.load(Ordering::Relaxed);
            let key_present = self.key_present.load(Ordering::Relaxed) != 0;
            let min_epoch = self.min_epoch.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == s1 {
                return Some((k0, k1, clear_gen, key_present, min_epoch));
            }
        }
        None
    }

    #[inline]
    fn load_full(&self) -> (u64, u64, u64, bool, u64) {
        loop {
            if let Some(state) = self.try_load_full() {
                return state;
            }
        }
    }

    fn acquire_write(&self) -> u64 {
        loop {
            let s = self.seq.load(Ordering::Relaxed);
            if (s & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            if self
                .seq
                .compare_exchange_weak(s, s.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                fence(Ordering::Release);
                return s;
            }
        }
    }

    #[inline]
    fn next_clear_gen(cur: u64) -> u64 {
        let next = cur.wrapping_add(1);
        if next == 0 { 1 } else { next }
    }
}

/// Snapshot of a single quiescent slot, verified against its seqlock counter.
struct SlotSnapshot {
    meta_and_fp: u64,
    clear_gen: u64,
    expires_secs: u64,
    age: u64,
    profile_gen: u64,
    src_ip_lo: u64,
    dst_ip_lo: u64,
    zone_tag_lo: u64,
    zone_tag_hi: u64,
    src_ip_hi: u64,
    dst_ip_hi: u64,
}

impl SlotSnapshot {
    #[inline]
    fn matches(&self, encoded: &EncodedKey, expected_meta: u64) -> bool {
        self.meta_and_fp == expected_meta
            && self.profile_gen == encoded.profile_gen
            && self.src_ip_lo == encoded.src_ip_lo
            && self.dst_ip_lo == encoded.dst_ip_lo
            && self.zone_tag_lo == encoded.zone_tag_lo
            && self.zone_tag_hi == encoded.zone_tag_hi
            && self.src_ip_hi == encoded.src_ip_hi
            && self.dst_ip_hi == encoded.dst_ip_hi
    }
}

enum WayCheck {
    Hit,
    Expired(u64),
    Miss,
}

/// One cache-line-aligned (128 B = 2 cache lines) lock-free validated slot.
///
/// Cache Line 0 holds the seqlock, fast-reject fingerprint/flags/port, clear_gen,
/// expiry, age, profile_gen, and low 64 bits of both IPs (full IPv4 key).
/// Cache Line 1 holds the 128-bit zone tag and upper 64 bits of IPv6 addresses.
#[repr(C, align(64))]
pub(super) struct SynCookieValidatedSlot {
    // --- Cache line 0 (64 bytes) ---
    seq: AtomicU64,
    meta_and_fp: AtomicU64,
    clear_gen: AtomicU64,
    expires_secs: AtomicU64,
    age: AtomicU64,
    profile_gen: AtomicU64,
    src_ip_lo: AtomicU64,
    dst_ip_lo: AtomicU64,
    // --- Cache line 1 (64 bytes) ---
    zone_tag_lo: AtomicU64,
    zone_tag_hi: AtomicU64,
    src_ip_hi: AtomicU64,
    dst_ip_hi: AtomicU64,
    _pad: [u64; 4],
}

impl SynCookieValidatedSlot {
    fn new_empty() -> Self {
        Self {
            seq: AtomicU64::new(0),
            meta_and_fp: AtomicU64::new(0),
            clear_gen: AtomicU64::new(0),
            expires_secs: AtomicU64::new(0),
            age: AtomicU64::new(0),
            profile_gen: AtomicU64::new(0),
            src_ip_lo: AtomicU64::new(0),
            dst_ip_lo: AtomicU64::new(0),
            zone_tag_lo: AtomicU64::new(0),
            zone_tag_hi: AtomicU64::new(0),
            src_ip_hi: AtomicU64::new(0),
            dst_ip_hi: AtomicU64::new(0),
            _pad: [0; 4],
        }
    }

    #[inline]
    fn check_way(
        &self,
        encoded: &EncodedKey,
        expected_meta: u64,
        clear_gen: u64,
        now_secs: u64,
    ) -> WayCheck {
        for _ in 0..MAX_SEQ_SPINS {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 == 0 {
                return WayCheck::Miss;
            }
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }

            let meta = self.meta_and_fp.load(Ordering::Relaxed);
            let slot_clear_gen = self.clear_gen.load(Ordering::Relaxed);
            if (meta & META_OCCUPIED) == 0 || slot_clear_gen != clear_gen {
                fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == s1 {
                    return WayCheck::Miss;
                }
                continue;
            }

            let expires_secs = self.expires_secs.load(Ordering::Relaxed);
            if expires_secs <= now_secs {
                fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == s1 {
                    return WayCheck::Expired(s1);
                }
                continue;
            }

            if meta != expected_meta {
                fence(Ordering::Acquire);
                if self.seq.load(Ordering::Relaxed) == s1 {
                    return WayCheck::Miss;
                }
                continue;
            }

            let profile_gen = self.profile_gen.load(Ordering::Relaxed);
            let src_ip_lo = self.src_ip_lo.load(Ordering::Relaxed);
            let dst_ip_lo = self.dst_ip_lo.load(Ordering::Relaxed);
            let zone_tag_lo = self.zone_tag_lo.load(Ordering::Relaxed);
            let zone_tag_hi = self.zone_tag_hi.load(Ordering::Relaxed);
            let src_ip_hi = self.src_ip_hi.load(Ordering::Relaxed);
            let dst_ip_hi = self.dst_ip_hi.load(Ordering::Relaxed);

            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) != s1 {
                continue;
            }

            if profile_gen == encoded.profile_gen
                && src_ip_lo == encoded.src_ip_lo
                && dst_ip_lo == encoded.dst_ip_lo
                && zone_tag_lo == encoded.zone_tag_lo
                && zone_tag_hi == encoded.zone_tag_hi
                && src_ip_hi == encoded.src_ip_hi
                && dst_ip_hi == encoded.dst_ip_hi
            {
                return WayCheck::Hit;
            }
            return WayCheck::Miss;
        }
        WayCheck::Miss
    }

    #[inline]
    fn read_stable(&self) -> Option<(u64, SlotSnapshot)> {
        for _ in 0..MAX_SEQ_SPINS {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let snap = SlotSnapshot {
                meta_and_fp: self.meta_and_fp.load(Ordering::Relaxed),
                clear_gen: self.clear_gen.load(Ordering::Relaxed),
                expires_secs: self.expires_secs.load(Ordering::Relaxed),
                age: self.age.load(Ordering::Relaxed),
                profile_gen: self.profile_gen.load(Ordering::Relaxed),
                src_ip_lo: self.src_ip_lo.load(Ordering::Relaxed),
                dst_ip_lo: self.dst_ip_lo.load(Ordering::Relaxed),
                zone_tag_lo: self.zone_tag_lo.load(Ordering::Relaxed),
                zone_tag_hi: self.zone_tag_hi.load(Ordering::Relaxed),
                src_ip_hi: self.src_ip_hi.load(Ordering::Relaxed),
                dst_ip_hi: self.dst_ip_hi.load(Ordering::Relaxed),
            };
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == s1 {
                return Some((s1, snap));
            }
        }
        None
    }

    #[inline]
    fn write_payload(
        &self,
        meta_and_fp: u64,
        clear_gen: u64,
        expires_secs: u64,
        age: u64,
        encoded: &EncodedKey,
    ) {
        self.meta_and_fp.store(meta_and_fp, Ordering::Relaxed);
        self.clear_gen.store(clear_gen, Ordering::Relaxed);
        self.expires_secs.store(expires_secs, Ordering::Relaxed);
        self.age.store(age, Ordering::Relaxed);
        self.profile_gen.store(encoded.profile_gen, Ordering::Relaxed);
        self.src_ip_lo.store(encoded.src_ip_lo, Ordering::Relaxed);
        self.dst_ip_lo.store(encoded.dst_ip_lo, Ordering::Relaxed);
        self.zone_tag_lo.store(encoded.zone_tag_lo, Ordering::Relaxed);
        self.zone_tag_hi.store(encoded.zone_tag_hi, Ordering::Relaxed);
        self.src_ip_hi.store(encoded.src_ip_hi, Ordering::Relaxed);
        self.dst_ip_hi.store(encoded.dst_ip_hi, Ordering::Relaxed);
    }

    #[inline]
    fn try_reclaim_expired(&self, expected_seq: u64) {
        if self
            .seq
            .compare_exchange(
                expected_seq,
                expected_seq.wrapping_add(1),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            fence(Ordering::Release);
            self.meta_and_fp.store(0, Ordering::Relaxed);
            self.seq
                .store(expected_seq.wrapping_add(2), Ordering::Release);
        }
    }
}

/// 4-way set with its own cache-line-isolated eviction clock (touched ONLY by
/// `insert()`, never by `contains_valid()`).
#[repr(C, align(64))]
pub(super) struct SynCookieValidatedSet {
    slots: [SynCookieValidatedSlot; SYN_COOKIE_VALIDATED_CACHE_WAYS],
    clock: AtomicU64,
    _pad: [u64; 7],
}

impl SynCookieValidatedSet {
    fn new_empty() -> Self {
        Self {
            slots: std::array::from_fn(|_| SynCookieValidatedSlot::new_empty()),
            clock: AtomicU64::new(0),
            _pad: [0; 7],
        }
    }
}

// Pin cache-line alignment and exact struct sizes at compile time.
const _: () = assert!(std::mem::size_of::<CacheKeyState>() == 64);
const _: () = assert!(std::mem::align_of::<CacheKeyState>() == 64);
const _: () = assert!(std::mem::size_of::<SynCookieValidatedSlot>() == 128);
const _: () = assert!(std::mem::align_of::<SynCookieValidatedSlot>() == 64);
const _: () = assert!(std::mem::size_of::<SynCookieValidatedSet>() == 576);
const _: () = assert!(std::mem::align_of::<SynCookieValidatedSet>() == 64);

/// Lock-free, bounded, 4-way set-associative validated-client whitelist shared
/// across all dataplane workers via `Arc<SynCookieValidatedCache>` (#19241).
pub(crate) struct SynCookieValidatedCache {
    key_state: CacheKeyState,
    sets: Box<[SynCookieValidatedSet]>,
    ttl_secs: u64,
}

const _: () = {
    fn assert_send_sync<T: Send + Sync>() {}
    let _ = assert_send_sync::<SynCookieValidatedCache>;
};

impl std::fmt::Debug for SynCookieValidatedCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (_, _, clear_gen) = self.key_state.load_hot();
        f.debug_struct("SynCookieValidatedCache")
            .field("sets", &self.sets.len())
            .field("ttl_secs", &self.ttl_secs)
            .field("clear_gen", &clear_gen)
            .finish()
    }
}

impl Default for SynCookieValidatedCache {
    fn default() -> Self {
        Self::new(
            SYN_COOKIE_VALIDATED_CACHE_CAPACITY,
            SYN_COOKIE_VALIDATED_CACHE_TTL_SECS,
        )
    }
}

impl SynCookieValidatedCache {
    pub(crate) fn new(capacity: usize, ttl_secs: u64) -> Self {
        let set_count = capacity.div_ceil(SYN_COOKIE_VALIDATED_CACHE_WAYS);
        let mut sets = Vec::with_capacity(set_count);
        for _ in 0..set_count {
            sets.push(SynCookieValidatedSet::new_empty());
        }
        Self {
            key_state: CacheKeyState::new(),
            sets: sets.into_boxed_slice(),
            ttl_secs,
        }
    }

    /// Production insert guarded by the validating worker's active
    /// `expected_hash_keys` (#19241).
    ///
    /// If the coordinator has already removed (`key_present == false`) or
    /// rotated (`[k0, k1] != expected_hash_keys`) the master key before this
    /// lagging worker rotated its `RuntimeView`, the insert is dropped instead
    /// of poisoning the new key generation with a revoked-key validation.
    pub(crate) fn insert_for_keys(
        &self,
        expected_hash_keys: [u64; 2],
        zone_tag: SynCookieZoneTag,
        profile_gen: u64,
        client: SynCookieClientKey,
        now_secs: u64,
    ) {
        self.insert_inner(Some(expected_hash_keys), zone_tag, profile_gen, client, now_secs);
    }

    #[cfg(test)]
    pub(crate) fn insert(
        &self,
        zone_tag: SynCookieZoneTag,
        profile_gen: u64,
        client: SynCookieClientKey,
        now_secs: u64,
    ) {
        self.insert_inner(None, zone_tag, profile_gen, client, now_secs);
    }

    fn insert_inner(
        &self,
        expected_hash_keys: Option<[u64; 2]>,
        zone_tag: SynCookieZoneTag,
        profile_gen: u64,
        client: SynCookieClientKey,
        now_secs: u64,
    ) {
        if self.sets.is_empty() {
            return;
        }
        let encoded = EncodedKey::new(zone_tag, profile_gen, client);
        let new_expires = now_secs.saturating_add(self.ttl_secs);

        for _ in 0..MAX_INSERT_ATTEMPTS {
            let (k0, k1, clear_gen) = if let Some(expected) = expected_hash_keys {
                let Some((k0, k1, clear_gen, key_present, _)) = self.key_state.try_load_full()
                else {
                    continue;
                };
                if !key_present || [k0, k1] != expected {
                    return;
                }
                (k0, k1, clear_gen)
            } else {
                let Some(hot) = self.key_state.try_load_hot() else {
                    continue;
                };
                hot
            };
            let key_hash = Self::key_hash_with_keys([k0, k1], zone_tag, profile_gen, client);
            let expected_meta = encoded.meta(key_hash);
            let set_index = self.set_index_from_hash(key_hash);
            let set = &self.sets[set_index];

            let mut matched: Option<(usize, u64, u64)> = None;
            let mut empty_or_expired: Option<(usize, u64)> = None;
            let mut oldest: Option<(usize, u64, u64)> = None;

            for (way, slot) in set.slots.iter().enumerate() {
                let Some((seq, snap)) = slot.read_stable() else {
                    continue;
                };
                let live_slot =
                    (snap.meta_and_fp & META_OCCUPIED) != 0 && snap.clear_gen == clear_gen;
                if !live_slot {
                    empty_or_expired.get_or_insert((way, seq));
                    continue;
                }
                if snap.matches(&encoded, expected_meta) {
                    matched = Some((way, seq, snap.expires_secs));
                    break;
                }
                if snap.expires_secs <= now_secs {
                    empty_or_expired.get_or_insert((way, seq));
                } else if oldest.is_none_or(|(_, _, oldest_age)| snap.age < oldest_age) {
                    oldest = Some((way, seq, snap.age));
                }
            }

            let (target_way, expected_seq, effective_expires) =
                if let Some((way, seq, existing_expires)) = matched {
                    (way, seq, new_expires.max(existing_expires))
                } else if let Some((way, seq)) = empty_or_expired {
                    (way, seq, new_expires)
                } else if let Some((way, seq, _)) = oldest {
                    (way, seq, new_expires)
                } else {
                    std::hint::spin_loop();
                    continue;
                };

            // Advisory pre-CAS check: if a concurrent key rotation or clear
            // advanced `clear_gen` while we scanned, restart so we re-verify
            // key presence/equality and stamp under the new generation.
            if self.key_state.clear_gen.load(Ordering::Relaxed) != clear_gen {
                continue;
            }

            let slot = &set.slots[target_way];
            if slot
                .seq
                .compare_exchange(
                    expected_seq,
                    expected_seq.wrapping_add(1),
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_err()
            {
                continue;
            }
            fence(Ordering::Release);

            let age = set.clock.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            slot.write_payload(expected_meta, clear_gen, effective_expires, age, &encoded);
            slot.seq
                .store(expected_seq.wrapping_add(2), Ordering::Release);
            return;
        }
    }

    /// Production non-destructive PEEK (#9419, #19241) guarded by the worker's
    /// active `expected_hash_keys`. Fails closed (`false`) if the coordinator
    /// has cleared or rotated the shared master key or if the key-state
    /// seqlock is contended beyond `MAX_SEQ_SPINS`.
    pub(crate) fn contains_valid_for_keys(
        &self,
        expected_hash_keys: [u64; 2],
        zone_tag: SynCookieZoneTag,
        profile_gen: u64,
        client: SynCookieClientKey,
        now_secs: u64,
    ) -> bool {
        self.contains_valid_inner(
            Some(expected_hash_keys),
            zone_tag,
            profile_gen,
            client,
            now_secs,
        )
    }

    /// Test-only unkeyed PEEK for direct `SynCookieValidatedCache::new()` unit
    /// tests that do not install a `SynCookieCodec`.
    #[cfg(test)]
    pub(crate) fn contains_valid(
        &self,
        zone_tag: SynCookieZoneTag,
        profile_gen: u64,
        client: SynCookieClientKey,
        now_secs: u64,
    ) -> bool {
        self.contains_valid_inner(None, zone_tag, profile_gen, client, now_secs)
    }

    fn contains_valid_inner(
        &self,
        expected_hash_keys: Option<[u64; 2]>,
        zone_tag: SynCookieZoneTag,
        profile_gen: u64,
        client: SynCookieClientKey,
        now_secs: u64,
    ) -> bool {
        if self.sets.is_empty() {
            return false;
        }
        let (k0, k1, clear_gen) = if let Some(expected) = expected_hash_keys {
            let Some((k0, k1, clear_gen, key_present, _)) = self.key_state.try_load_full() else {
                return false;
            };
            if !key_present || [k0, k1] != expected {
                return false;
            }
            (k0, k1, clear_gen)
        } else {
            let Some(hot) = self.key_state.try_load_hot() else {
                return false;
            };
            hot
        };
        let key_hash = Self::key_hash_with_keys([k0, k1], zone_tag, profile_gen, client);
        let encoded = EncodedKey::new(zone_tag, profile_gen, client);
        let expected_meta = encoded.meta(key_hash);
        let set_index = self.set_index_from_hash(key_hash);
        let set = &self.sets[set_index];

        let mut valid = false;
        for slot in set.slots.iter() {
            match slot.check_way(&encoded, expected_meta, clear_gen, now_secs) {
                WayCheck::Hit => {
                    valid = true;
                    break;
                }
                WayCheck::Expired(s1) => {
                    slot.try_reclaim_expired(s1);
                }
                WayCheck::Miss => {}
            }
        }
        valid
    }

    /// Synchronize cache hash keys (or clear fail-closed on `None`) guarded by
    /// coordinator `publish_epoch`.
    ///
    /// - Standalone `ScreenState` outside a coordinator keeps `min_epoch == 0`
    ///   and calls with `publish_epoch == 0`, so `0 < 0` is false and updates
    ///   apply whenever the key state changes.
    /// - Once coordinator-managed (`min_epoch >= 1`), any call with
    ///   `publish_epoch < min_epoch` (including a stale/default epoch `0` or a
    ///   lagging worker rotating through an older snapshot) is ignored,
    ///   preventing stale workers from regressing keys or wiping entries
    ///   validated under a newer publish.
    pub(crate) fn sync_hash_keys_for_epoch(
        &self,
        publish_epoch: u64,
        hash_keys: Option<[u64; 2]>,
    ) {
        let (k0, k1, _, key_present, min_epoch) = self.key_state.load_full();
        if publish_epoch < min_epoch {
            return;
        }
        if publish_epoch == min_epoch {
            match hash_keys {
                Some(new_keys) if key_present && [k0, k1] == new_keys => return,
                None if !key_present => return,
                _ => {}
            }
        }

        let seq = self.key_state.acquire_write();
        let cur_min_epoch = self.key_state.min_epoch.load(Ordering::Relaxed);
        if publish_epoch < cur_min_epoch {
            self.key_state
                .seq
                .store(seq.wrapping_add(2), Ordering::Release);
            return;
        }
        if publish_epoch > cur_min_epoch {
            self.key_state
                .min_epoch
                .store(publish_epoch, Ordering::Relaxed);
        }
        let cur_k0 = self.key_state.k0.load(Ordering::Relaxed);
        let cur_k1 = self.key_state.k1.load(Ordering::Relaxed);
        let cur_present = self.key_state.key_present.load(Ordering::Relaxed) != 0;
        let cur_gen = self.key_state.clear_gen.load(Ordering::Relaxed);

        match hash_keys {
            Some(new_keys) => {
                if !cur_present || [cur_k0, cur_k1] != new_keys {
                    self.key_state.k0.store(new_keys[0], Ordering::Relaxed);
                    self.key_state.k1.store(new_keys[1], Ordering::Relaxed);
                    self.key_state.key_present.store(1, Ordering::Relaxed);
                    self.key_state
                        .clear_gen
                        .store(CacheKeyState::next_clear_gen(cur_gen), Ordering::Relaxed);
                }
            }
            None => {
                if cur_present {
                    self.key_state.key_present.store(0, Ordering::Relaxed);
                    self.key_state
                        .clear_gen
                        .store(CacheKeyState::next_clear_gen(cur_gen), Ordering::Relaxed);
                }
            }
        }
        self.key_state
            .seq
            .store(seq.wrapping_add(2), Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn set_hash_keys(&self, hash_keys: [u64; 2]) {
        self.sync_hash_keys_for_epoch(0, Some(hash_keys));
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        let seq = self.key_state.acquire_write();
        let cur_gen = self.key_state.clear_gen.load(Ordering::Relaxed);
        self.key_state.key_present.store(0, Ordering::Relaxed);
        self.key_state
            .clear_gen
            .store(CacheKeyState::next_clear_gen(cur_gen), Ordering::Relaxed);
        self.key_state
            .seq
            .store(seq.wrapping_add(2), Ordering::Release);
    }

    #[inline]
    fn set_index_from_hash(&self, hash: u64) -> usize {
        let len = self.sets.len();
        debug_assert!(len > 0);
        if len.is_power_of_two() {
            (hash as usize) & (len - 1)
        } else {
            (hash as usize) % len
        }
    }

    #[inline]
    fn key_hash_with_keys(
        hash_keys: [u64; 2],
        zone_tag: SynCookieZoneTag,
        profile_gen: u64,
        client: SynCookieClientKey,
    ) -> u64 {
        let mut sip = SipHash24::new(hash_keys[0], hash_keys[1]);
        sip.write_u64(zone_tag[0]);
        sip.write_u64(zone_tag[1]);
        sip.write_u64(profile_gen);
        sip.write_ip(client.src_ip);
        sip.write_ip(client.dst_ip);
        sip.write_u16(client.dst_port);
        sip.finish()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let (_, _, clear_gen) = self.key_state.load_hot();
        let mut count = 0;
        for set in self.sets.iter() {
            for slot in set.slots.iter() {
                if let Some((_, snap)) = slot.read_stable() {
                    if (snap.meta_and_fp & META_OCCUPIED) != 0 && snap.clear_gen == clear_gen {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.sets.len() * SYN_COOKIE_VALIDATED_CACHE_WAYS
    }

    #[cfg(test)]
    pub(crate) fn debug_set_index(
        &self,
        zone_tag: SynCookieZoneTag,
        profile_gen: u64,
        client: SynCookieClientKey,
    ) -> Option<usize> {
        if self.sets.is_empty() {
            return None;
        }
        let (k0, k1, _) = self.key_state.load_hot();
        let hash = Self::key_hash_with_keys([k0, k1], zone_tag, profile_gen, client);
        Some(self.set_index_from_hash(hash))
    }

    #[cfg(test)]
    pub(crate) fn debug_slot_size_and_align() -> (usize, usize, usize, usize, usize, usize) {
        (
            std::mem::size_of::<CacheKeyState>(),
            std::mem::align_of::<CacheKeyState>(),
            std::mem::size_of::<SynCookieValidatedSlot>(),
            std::mem::align_of::<SynCookieValidatedSlot>(),
            std::mem::size_of::<SynCookieValidatedSet>(),
            std::mem::align_of::<SynCookieValidatedSet>(),
        )
    }
}

/// #19241: coordinator-owned authoritative per-zone SYN-cookie profile
/// generation tracker.
///
/// Workers share one `SynCookieValidatedCache`, and entries key on
/// `(zone_tag, profile_gen, client)`. Computing `profile_gen` once on
/// `Coordinator::publish_runtime_view` guarantees every worker adopts the exact
/// same generation for each zone even when a worker skips an intermediate
/// `ForwardingState` publish on `ArcSwap`, and ensures removed-then-recreated
/// zones never reuse an old generation (#9740).
#[derive(Debug, Default)]
pub(crate) struct SynCookieProfileGenTracker {
    clock: u64,
    zones: FxHashMap<String, ((bool, u32, u32), u64)>,
}

impl SynCookieProfileGenTracker {
    pub(crate) fn reconcile(
        &mut self,
        profiles: &FxHashMap<String, ScreenProfile>,
    ) -> Arc<FxHashMap<String, u64>> {
        let mut prev = std::mem::take(&mut self.zones);
        let mut next_state = FxHashMap::default();
        let mut published = FxHashMap::default();
        next_state.reserve(profiles.len());
        published.reserve(profiles.len());

        let mut zone_names: Vec<&String> = profiles.keys().collect();
        zone_names.sort_unstable();
        for zone in zone_names {
            let profile = &profiles[zone];
            let sig = super::ScreenState::syn_cookie_profile_signature(profile);
            let profile_gen = match prev.remove(zone) {
                Some((old_sig, old_gen)) if old_sig == sig => old_gen,
                _ => {
                    self.clock = self.clock.wrapping_add(1);
                    if self.clock == 0 {
                        self.clock = 1;
                    }
                    self.clock
                }
            };
            next_state.insert(zone.clone(), (sig, profile_gen));
            published.insert(zone.clone(), profile_gen);
        }
        self.zones = next_state;
        Arc::new(published)
    }
}
