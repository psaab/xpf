//! #19214/#20106: lock-free two-tier per-second window rate limiter for
//! `SlowPathOutlet::HostReply` (`xpf-usp2`).
//!
//! Enforces a cache-line-isolated per-source-bucket cap (IPv4 `/32`, IPv6 `/64`
//! prefix) BEFORE charging the aggregate ceiling, and isolates the hot global
//! counters on their own 64-byte cache line so single-source flood rejections
//! never false-share with read-mostly configuration ceilings or unrelated peer
//! buckets.

use std::sync::atomic::{AtomicU64, Ordering};

pub(super) const HOST_REPLY_RATE_LIMIT_PACKETS_PER_SEC: u64 = 10_000;
pub(super) const HOST_REPLY_RATE_LIMIT_BYTES_PER_SEC: u64 = 16 * 1024 * 1024;
pub(super) const HOST_REPLY_PER_SRC_RATE_LIMIT_PACKETS_PER_SEC: u64 = 1_000;
pub(super) const HOST_REPLY_PER_SRC_RATE_LIMIT_BYTES_PER_SEC: u64 = 2 * 1024 * 1024;
pub(super) const HOST_REPLY_SOURCE_BUCKETS: usize = 256;

/// Bit layout for generation-tagged lock-free fixed-window counters (#20695):
/// top 24 bits carry a monotonic rollover generation (`GEN_MASK`), and the low
/// 40 bits carry the window second or usage count (up to ~1.1e12 packets/sec or
/// ~1.1 TB/sec, and ~34,865 years of monotonic seconds). Because each counter
/// tags its own value with the window generation, rollover publishes a fresh
/// generation in one atomic CAS with ZERO post-publish zeroing stores — another
/// worker can never observe stale previous-second counts in a new window, and
/// no delayed zeroing store can ever erase a concurrent worker's reservation.
const VALUE_BITS: u32 = 40;
const VALUE_MASK: u64 = (1u64 << VALUE_BITS) - 1;
const GEN_MASK: u64 = (1u64 << (64 - VALUE_BITS)) - 1;

#[inline]
const fn pack_tagged(gen_id: u64, val: u64) -> u64 {
    ((gen_id & GEN_MASK) << VALUE_BITS) | (val & VALUE_MASK)
}

#[inline]
const fn unpack_tagged(raw: u64) -> (u64, u64) {
    ((raw >> VALUE_BITS) & GEN_MASK, raw & VALUE_MASK)
}

#[inline]
const fn unpack_for_gen(raw: u64, want_gen: u64) -> u64 {
    let (tag, val) = unpack_tagged(raw);
    if tag == (want_gen & GEN_MASK) {
        val
    } else {
        0
    }
}

/// #20106/#20695: cache-line-isolated lock-free fixed-window counter slot used
/// for both per-source buckets and the aggregate global window inside
/// [`AtomicHostReplyRateLimiter`]. Pinned to 64 bytes so distinct buckets and
/// the global aggregate never false-share across AF_XDP worker cores.
#[repr(align(64))]
pub(super) struct AtomicHostReplyWindow {
    /// Packed `(gen_24 << 40) | (window_sec_40)`.
    window_state: AtomicU64,
    /// Packed `(gen_24 << 40) | (packets_40)`.
    packets_in_window: AtomicU64,
    /// Packed `(gen_24 << 40) | (bytes_40)`.
    bytes_in_window: AtomicU64,
}

const _: () = {
    assert!(std::mem::size_of::<AtomicHostReplyWindow>() == 64);
    assert!(std::mem::align_of::<AtomicHostReplyWindow>() == 64);
};

impl AtomicHostReplyWindow {
    fn new(initial_sec: u64) -> Self {
        Self {
            window_state: AtomicU64::new(pack_tagged(1, initial_sec)),
            packets_in_window: AtomicU64::new(pack_tagged(1, 0)),
            bytes_in_window: AtomicU64::new(pack_tagged(1, 0)),
        }
    }

    #[inline]
    pub(super) fn try_admit_at(
        &self,
        now_sec: u64,
        bytes: u64,
        max_pkts: u64,
        max_bytes: u64,
    ) -> Option<u64> {
        self.try_admit_at_with_hook(now_sec, bytes, max_pkts, max_bytes, || {})
    }

    #[inline]
    pub(super) fn try_admit_at_with_hook<F>(
        &self,
        now_sec: u64,
        bytes: u64,
        max_pkts: u64,
        max_bytes: u64,
        mut on_after_publish: F,
    ) -> Option<u64>
    where
        F: FnMut(),
    {
        let clamped_now = now_sec & VALUE_MASK;
        let max_pkts_eff = max_pkts.min(VALUE_MASK);
        let max_bytes_eff = max_bytes.min(VALUE_MASK);
        loop {
            let state = self.window_state.load(Ordering::Acquire);
            let (cur_gen, cur_sec) = unpack_tagged(state);
            let (active_gen, active_sec, expected_state) = if clamped_now > cur_sec {
                let next_gen = cur_gen.wrapping_add(1) & GEN_MASK;
                let next_state = pack_tagged(next_gen, clamped_now);
                match self.window_state.compare_exchange(
                    state,
                    next_state,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        on_after_publish();
                        (next_gen, clamped_now, next_state)
                    }
                    Err(_) => continue,
                }
            } else {
                (cur_gen, cur_sec, state)
            };

            // Read-only fast-reject avoids MESI write-invalidation thrash under flood.
            if max_pkts_eff == 0 || bytes > max_bytes_eff || bytes > VALUE_MASK {
                return None;
            }
            let cur_pkts = unpack_for_gen(self.packets_in_window.load(Ordering::Acquire), active_gen);
            let cur_bytes = unpack_for_gen(self.bytes_in_window.load(Ordering::Acquire), active_gen);
            if cur_pkts >= max_pkts_eff || cur_bytes.saturating_add(bytes) > max_bytes_eff {
                if self.window_state.load(Ordering::Acquire) != expected_state {
                    continue;
                }
                return None;
            }

            // Bounded generation-tagged CAS reservation: counters carrying a prior
            // generation automatically start from 0 with zero separate reset stores.
            let pkt_res = self.packets_in_window.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |raw| {
                    if self.window_state.load(Ordering::Acquire) != expected_state {
                        return None;
                    }
                    let cur = unpack_for_gen(raw, active_gen);
                    (cur < max_pkts_eff).then(|| pack_tagged(active_gen, cur + 1))
                },
            );
            if pkt_res.is_err() {
                if self.window_state.load(Ordering::Acquire) != expected_state {
                    continue;
                }
                return None;
            }

            let byte_res = self.bytes_in_window.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |raw| {
                    if self.window_state.load(Ordering::Acquire) != expected_state {
                        return None;
                    }
                    let cur = unpack_for_gen(raw, active_gen);
                    let next = cur.saturating_add(bytes);
                    (next <= max_bytes_eff).then(|| pack_tagged(active_gen, next))
                },
            );
            if byte_res.is_err() {
                self.refund_packets_for_gen(active_gen);
                if self.window_state.load(Ordering::Acquire) != expected_state {
                    continue;
                }
                return None;
            }
            return Some(active_sec);
        }
    }

    #[inline]
    fn refund_packets_for_gen(&self, want_gen: u64) {
        let _ = self
            .packets_in_window
            .try_update(Ordering::AcqRel, Ordering::Acquire, |raw| {
                let (tag, cur) = unpack_tagged(raw);
                (tag == (want_gen & GEN_MASK))
                    .then(|| pack_tagged(want_gen, cur.saturating_sub(1)))
            });
    }

    #[inline]
    pub(super) fn refund(&self, window_sec: u64, bytes: u64) {
        let (cur_gen, cur_sec) = unpack_tagged(self.window_state.load(Ordering::Acquire));
        if cur_sec == (window_sec & VALUE_MASK) {
            self.refund_packets_for_gen(cur_gen);
            let _ = self
                .bytes_in_window
                .try_update(Ordering::AcqRel, Ordering::Acquire, |raw| {
                    let (tag, cur) = unpack_tagged(raw);
                    (tag == cur_gen).then(|| pack_tagged(cur_gen, cur.saturating_sub(bytes)))
                });
        }
    }

    #[cfg(test)]
    pub(super) fn current_window_sec(&self) -> u64 {
        unpack_tagged(self.window_state.load(Ordering::Acquire)).1
    }

    #[cfg(test)]
    pub(super) fn current_packets(&self) -> u64 {
        let cur_gen = unpack_tagged(self.window_state.load(Ordering::Acquire)).0;
        unpack_for_gen(self.packets_in_window.load(Ordering::Acquire), cur_gen)
    }

    #[cfg(test)]
    pub(super) fn current_bytes(&self) -> u64 {
        let cur_gen = unpack_tagged(self.window_state.load(Ordering::Acquire)).0;
        unpack_for_gen(self.bytes_in_window.load(Ordering::Acquire), cur_gen)
    }

    #[cfg(test)]
    fn reset_counts(&self) {
        let _ = self
            .window_state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |raw| {
                let (cur_gen, cur_sec) = unpack_tagged(raw);
                Some(pack_tagged(cur_gen.wrapping_add(1) & GEN_MASK, cur_sec))
            });
    }
}

/// #20106: read-mostly ceiling configuration kept on its own 64-byte cache line
/// apart from the hot mutable [`AtomicHostReplyWindow`] aggregate counters.
#[repr(align(64))]
struct HostReplyLimiterConfig {
    max_packets_per_sec: AtomicU64,
    max_bytes_per_sec: AtomicU64,
    per_src_max_packets_per_sec: AtomicU64,
    per_src_max_bytes_per_sec: AtomicU64,
}

const _: () = {
    assert!(std::mem::size_of::<HostReplyLimiterConfig>() == 64);
    assert!(std::mem::align_of::<HostReplyLimiterConfig>() == 64);
};

/// #20106: extract a keyed hash bucket for an L3 packet's source address
/// (IPv4 `/32`, IPv6 `/64` prefix to prevent IID-rotation bypass) with zero
/// heap allocation.
#[inline]
pub(super) fn host_reply_source_bucket(l3_bytes: &[u8]) -> usize {
    let seed = crate::hot_hash_seed::hot_path_hash_seed();
    let mut h = seed;
    match l3_bytes.first().map(|b| b >> 4) {
        Some(4) if l3_bytes.len() >= 20 => {
            let src = u32::from_ne_bytes([l3_bytes[12], l3_bytes[13], l3_bytes[14], l3_bytes[15]]);
            h ^= 4u64.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            h ^= u64::from(src);
        }
        Some(6) if l3_bytes.len() >= 40 => {
            let prefix = u64::from_ne_bytes([
                l3_bytes[8],
                l3_bytes[9],
                l3_bytes[10],
                l3_bytes[11],
                l3_bytes[12],
                l3_bytes[13],
                l3_bytes[14],
                l3_bytes[15],
            ]);
            h ^= 6u64.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            h ^= prefix;
        }
        _ => return 0,
    }
    // SplitMix64 finalizer
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as usize) & (HOST_REPLY_SOURCE_BUCKETS - 1)
}

/// #19214/#20106: lock-free two-tier per-second window rate limiter for
/// `SlowPathOutlet::HostReply`. Evaluated BEFORE `frame[l3..].to_vec()`.
pub(super) struct AtomicHostReplyRateLimiter {
    config: HostReplyLimiterConfig,
    pub(super) global: AtomicHostReplyWindow,
    source_buckets: Box<[AtomicHostReplyWindow]>,
}

const _: () = {
    assert!(std::mem::align_of::<AtomicHostReplyRateLimiter>() == 64);
    assert!(std::mem::offset_of!(AtomicHostReplyRateLimiter, global) >= 64);
};

impl AtomicHostReplyRateLimiter {
    pub(super) fn new(max_packets_per_sec: u64, max_bytes_per_sec: u64) -> Self {
        let now_sec = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        let per_src_pkts = HOST_REPLY_PER_SRC_RATE_LIMIT_PACKETS_PER_SEC.min(max_packets_per_sec);
        let per_src_bytes = HOST_REPLY_PER_SRC_RATE_LIMIT_BYTES_PER_SEC.min(max_bytes_per_sec);
        Self::new_with_per_src_at(
            max_packets_per_sec,
            max_bytes_per_sec,
            per_src_pkts,
            per_src_bytes,
            now_sec,
        )
    }

    #[cfg(test)]
    pub(super) fn new_at(max_packets_per_sec: u64, max_bytes_per_sec: u64, initial_sec: u64) -> Self {
        Self::new_with_per_src_at(
            max_packets_per_sec,
            max_bytes_per_sec,
            max_packets_per_sec,
            max_bytes_per_sec,
            initial_sec,
        )
    }

    pub(super) fn new_with_per_src_at(
        max_packets_per_sec: u64,
        max_bytes_per_sec: u64,
        per_src_max_packets_per_sec: u64,
        per_src_max_bytes_per_sec: u64,
        initial_sec: u64,
    ) -> Self {
        let mut buckets = Vec::with_capacity(HOST_REPLY_SOURCE_BUCKETS);
        for _ in 0..HOST_REPLY_SOURCE_BUCKETS {
            buckets.push(AtomicHostReplyWindow::new(initial_sec));
        }
        Self {
            config: HostReplyLimiterConfig {
                max_packets_per_sec: AtomicU64::new(max_packets_per_sec),
                max_bytes_per_sec: AtomicU64::new(max_bytes_per_sec),
                per_src_max_packets_per_sec: AtomicU64::new(per_src_max_packets_per_sec),
                per_src_max_bytes_per_sec: AtomicU64::new(per_src_max_bytes_per_sec),
            },
            global: AtomicHostReplyWindow::new(initial_sec),
            source_buckets: buckets.into_boxed_slice(),
        }
    }

    #[inline]
    pub(super) fn try_admit_for_packet(&self, l3_bytes: &[u8]) -> Option<(u64, usize, u64)> {
        let now_sec = crate::afxdp::monotonic_nanos() / 1_000_000_000;
        let bucket = host_reply_source_bucket(l3_bytes);
        let bytes = l3_bytes.len() as u64;
        self.try_admit_bucket_at(now_sec, bucket, bytes)
    }

    #[inline]
    pub(super) fn try_admit_bucket_at(
        &self,
        now_sec: u64,
        bucket: usize,
        bytes: u64,
    ) -> Option<(u64, usize, u64)> {
        let per_src_pkts = self.config.per_src_max_packets_per_sec.load(Ordering::Relaxed);
        let per_src_bytes = self.config.per_src_max_bytes_per_sec.load(Ordering::Relaxed);
        let src_sec = self.source_buckets[bucket].try_admit_at(
            now_sec,
            bytes,
            per_src_pkts,
            per_src_bytes,
        )?;
        let Some(global_sec) = self.try_admit_at(now_sec, bytes) else {
            self.source_buckets[bucket].refund(src_sec, bytes);
            return None;
        };
        Some((global_sec, bucket, src_sec))
    }

    #[inline]
    pub(super) fn try_admit_at(&self, now_sec: u64, bytes: u64) -> Option<u64> {
        let max_pkts = self.config.max_packets_per_sec.load(Ordering::Relaxed);
        let max_bytes = self.config.max_bytes_per_sec.load(Ordering::Relaxed);
        self.global.try_admit_at(now_sec, bytes, max_pkts, max_bytes)
    }

    #[inline]
    pub(super) fn refund_bucket(&self, global_sec: u64, bucket: usize, src_sec: u64, bytes: u64) {
        self.source_buckets[bucket].refund(src_sec, bytes);
        self.refund(global_sec, bytes);
    }

    #[inline]
    pub(super) fn refund(&self, window_sec: u64, bytes: u64) {
        self.global.refund(window_sec, bytes);
    }

    #[cfg(test)]
    pub(super) fn set_limits_for_test(&self, max_packets_per_sec: u64, max_bytes_per_sec: u64) {
        self.config
            .max_packets_per_sec
            .store(max_packets_per_sec, Ordering::Relaxed);
        self.config
            .max_bytes_per_sec
            .store(max_bytes_per_sec, Ordering::Relaxed);
        self.config
            .per_src_max_packets_per_sec
            .store(max_packets_per_sec, Ordering::Relaxed);
        self.config
            .per_src_max_bytes_per_sec
            .store(max_bytes_per_sec, Ordering::Relaxed);
        self.global.reset_counts();
        for b in self.source_buckets.iter() {
            b.reset_counts();
        }
    }

    #[cfg(test)]
    pub(super) fn set_per_source_limits_for_test(
        &self,
        per_src_packets_per_sec: u64,
        per_src_bytes_per_sec: u64,
    ) {
        self.config
            .per_src_max_packets_per_sec
            .store(per_src_packets_per_sec, Ordering::Relaxed);
        self.config
            .per_src_max_bytes_per_sec
            .store(per_src_bytes_per_sec, Ordering::Relaxed);
        for b in self.source_buckets.iter() {
            b.reset_counts();
        }
    }
}
