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

/// #20106: cache-line-isolated lock-free fixed-window counter slot used for
/// both per-source buckets and the aggregate global window inside
/// [`AtomicHostReplyRateLimiter`]. Pinned to 64 bytes so distinct buckets and
/// the global aggregate never false-share across AF_XDP worker cores.
#[repr(align(64))]
pub(super) struct AtomicHostReplyWindow {
    pub(super) window_sec: AtomicU64,
    pub(super) packets_in_window: AtomicU64,
    pub(super) bytes_in_window: AtomicU64,
}

const _: () = {
    assert!(std::mem::size_of::<AtomicHostReplyWindow>() == 64);
    assert!(std::mem::align_of::<AtomicHostReplyWindow>() == 64);
};

impl AtomicHostReplyWindow {
    fn new(initial_sec: u64) -> Self {
        Self {
            window_sec: AtomicU64::new(initial_sec),
            packets_in_window: AtomicU64::new(0),
            bytes_in_window: AtomicU64::new(0),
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
        let mut cur_sec = self.window_sec.load(Ordering::Acquire);
        if now_sec > cur_sec {
            if self
                .window_sec
                .compare_exchange(cur_sec, now_sec, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.packets_in_window.store(0, Ordering::Release);
                self.bytes_in_window.store(0, Ordering::Release);
                cur_sec = now_sec;
            } else {
                cur_sec = self.window_sec.load(Ordering::Acquire);
            }
        }
        let active_sec = cur_sec.max(now_sec);
        // Read-only fast-reject avoids MESI write-invalidation thrash under flood.
        if self.packets_in_window.load(Ordering::Relaxed) >= max_pkts
            || self
                .bytes_in_window
                .load(Ordering::Relaxed)
                .saturating_add(bytes)
                > max_bytes
        {
            return None;
        }
        // Bounded CAS reservation never overshoots and never needs wrapping fetch_sub.
        if self
            .packets_in_window
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                (v < max_pkts).then_some(v + 1)
            })
            .is_err()
        {
            return None;
        }
        if self
            .bytes_in_window
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                let next = v.saturating_add(bytes);
                (next <= max_bytes).then_some(next)
            })
            .is_err()
        {
            if self.window_sec.load(Ordering::Acquire) == active_sec {
                let _ = self.packets_in_window.try_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |v| Some(v.saturating_sub(1)),
                );
            }
            return None;
        }
        Some(active_sec)
    }

    #[inline]
    pub(super) fn refund(&self, window_sec: u64, bytes: u64) {
        if self.window_sec.load(Ordering::Acquire) == window_sec {
            let _ = self
                .packets_in_window
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(1))
                });
            let _ = self
                .bytes_in_window
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(bytes))
                });
        }
    }

    #[cfg(test)]
    fn reset_counts(&self) {
        self.packets_in_window.store(0, Ordering::Relaxed);
        self.bytes_in_window.store(0, Ordering::Relaxed);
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
