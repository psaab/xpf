//! Non-blocking sharded RFC 8158 attribution event ring (`NatLogRing`) and
//! fixed-size 64-byte cache-line-aligned `NatLogEvent` records (#19581).
//!
//! # HPC Invariants
//! - `NatLogEvent` is exactly 64 bytes (`#[repr(C, align(64))]`, `Copy`,
//!   pointer-free) so ring writes never straddle cache lines and never allocate
//!   on the worker fast path.
//! - `NatLogRing` partitions events across 16 cache-line-aligned shards
//!   (`#[repr(align(64))]`) using `try_lock()` so control-plane drains never
//!   stall dataplane worker threads.
//! - Hot atomic counters are isolated on distinct 64-byte cache lines
//!   (`CacheAlignedAtomicU64`) to prevent false sharing across workers.
//! - Refusal events (`PoolExhausted`, `QuotaExceeded`) may occupy at most half
//!   of each shard and `PoolExhausted` is rate-limited (1/s per pool) so
//!   refusal floods can never evict block lifecycle records (`BlockAlloc`,
//!   `BlockFree`, `BlockActive`).

use super::occupancy::pat_mix;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

/// Number of cache-line-aligned attribution log ring shards (power of 2).
pub(crate) const NATLOG_SHARDS: usize = 16;
/// Fixed preallocated event slots per attribution log shard (total = 8,192).
pub(crate) const NATLOG_SHARD_CAP: usize = 512;

/// Single cache-line-isolated atomic counter to eliminate false sharing across
/// worker cores on hot paths.
#[derive(Debug, Default)]
#[repr(align(64))]
pub(crate) struct CacheAlignedAtomicU64(AtomicU64);

const _: () = assert!(std::mem::align_of::<CacheAlignedAtomicU64>() == 64);

impl CacheAlignedAtomicU64 {
    #[inline]
    pub(crate) const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }

    #[inline]
    pub(crate) fn load(&self, ord: Ordering) -> u64 {
        self.0.load(ord)
    }

    #[inline]
    pub(crate) fn fetch_add(&self, v: u64, ord: Ordering) -> u64 {
        self.0.fetch_add(v, ord)
    }

    #[inline]
    pub(crate) fn fetch_max(&self, v: u64, ord: Ordering) -> u64 {
        self.0.fetch_max(v, ord)
    }

    #[inline]
    pub(crate) fn compare_exchange_weak(
        &self,
        current: u64,
        new: u64,
        success: Ordering,
        failure: Ordering,
    ) -> Result<u64, u64> {
        self.0.compare_exchange_weak(current, new, success, failure)
    }
}

/// RFC 8158 attribution event class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum NatLogKind {
    BlockAlloc = 1,
    BlockFree = 2,
    BlockActive = 3,
    PoolExhausted = 4,
    QuotaExceeded = 5,
}

impl NatLogKind {
    #[inline]
    pub(crate) fn as_wire(self) -> &'static str {
        match self {
            Self::BlockAlloc => "block-alloc",
            Self::BlockFree => "block-free",
            Self::BlockActive => "block-active",
            Self::PoolExhausted => "pool-exhausted",
            Self::QuotaExceeded => "quota-exceeded",
        }
    }

    #[inline]
    pub(crate) fn is_refusal(self) -> bool {
        matches!(self, Self::PoolExhausted | Self::QuotaExceeded)
    }
}

/// Fixed-size, pointer-free, cache-line-aligned attribution log record.
/// Sized to exactly 64 bytes so ring writes never straddle cache lines and
/// never heap-allocate on the worker fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(64))]
pub(crate) struct NatLogEvent {
    pub(crate) timestamp_ns: u64,
    pub(crate) sub_ip_v6: [u8; 16],
    pub(crate) ext_ip_v6: [u8; 16],
    pub(crate) routing_scope: u32,
    pub(crate) limit: u32,
    pub(crate) port_low: u16,
    pub(crate) port_high: u16,
    pub(crate) kind: u8,
    pub(crate) sub_is_v6: u8,
    pub(crate) ext_is_v6: u8,
    pub(crate) _pad: [u8; 9],
}

// Compile-time HPC layout pins (docs/engineering-standards-hpc.md).
const _: () = assert!(std::mem::size_of::<NatLogEvent>() == 64);
const _: () = assert!(std::mem::align_of::<NatLogEvent>() == 64);

impl Default for NatLogEvent {
    fn default() -> Self {
        Self {
            timestamp_ns: 0,
            sub_ip_v6: [0; 16],
            ext_ip_v6: [0; 16],
            routing_scope: 0,
            limit: 0,
            port_low: 0,
            port_high: 0,
            kind: 0,
            sub_is_v6: 0,
            ext_is_v6: 0,
            _pad: [0; 9],
        }
    }
}

impl NatLogEvent {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        kind: NatLogKind,
        sub_ip: IpAddr,
        ext_ip: IpAddr,
        routing_scope: u32,
        port_low: u16,
        port_high: u16,
        limit: u32,
        timestamp_ns: u64,
    ) -> Self {
        let (sub_ip_v6, sub_is_v6) = encode_ip_bytes(sub_ip);
        let (ext_ip_v6, ext_is_v6) = encode_ip_bytes(ext_ip);
        Self {
            timestamp_ns,
            sub_ip_v6,
            ext_ip_v6,
            routing_scope,
            limit,
            port_low,
            port_high,
            kind: kind as u8,
            sub_is_v6,
            ext_is_v6,
            _pad: [0; 9],
        }
    }

    pub(crate) fn kind_enum(&self) -> Option<NatLogKind> {
        match self.kind {
            1 => Some(NatLogKind::BlockAlloc),
            2 => Some(NatLogKind::BlockFree),
            3 => Some(NatLogKind::BlockActive),
            4 => Some(NatLogKind::PoolExhausted),
            5 => Some(NatLogKind::QuotaExceeded),
            _ => None,
        }
    }

    pub(crate) fn subscriber_ip(&self) -> IpAddr {
        decode_ip_bytes(self.sub_ip_v6, self.sub_is_v6 != 0)
    }

    pub(crate) fn external_ip(&self) -> IpAddr {
        decode_ip_bytes(self.ext_ip_v6, self.ext_is_v6 != 0)
    }
}

#[inline]
fn encode_ip_bytes(ip: IpAddr) -> ([u8; 16], u8) {
    match ip {
        IpAddr::V4(v4) => {
            let mut buf = [0u8; 16];
            buf[..4].copy_from_slice(&v4.octets());
            (buf, 0)
        }
        IpAddr::V6(v6) => (v6.octets(), 1),
    }
}

#[inline]
fn decode_ip_bytes(bytes: [u8; 16], is_v6: bool) -> IpAddr {
    if is_v6 {
        IpAddr::V6(std::net::Ipv6Addr::from(bytes))
    } else {
        IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    }
}

/// One cache-line-aligned attribution log ring shard.
#[derive(Debug)]
#[repr(align(64))]
pub(crate) struct NatLogRingShard {
    inner: Mutex<VecDeque<NatLogEvent>>,
}

const _: () = assert!(std::mem::align_of::<NatLogRingShard>() == 64);

impl NatLogRingShard {
    fn new() -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(NATLOG_SHARD_CAP)),
        }
    }
}

/// Non-blocking sharded attribution event ring with cache-line-isolated hot
/// counters and fair round-robin shard draining.
///
/// Active attribution producers eagerly preallocate all 16 shards at setup
/// (`NatLogRing::new`) so worker fast paths never allocate. Producer-less
/// disabled/placeholder allocators use `NatLogRing::empty` (#20782) so they
/// reserve zero event-ring storage until/unless control-plane handoff carries
/// pending attribution records across a pool edit.
#[derive(Debug)]
pub(crate) struct NatLogRing {
    shards: OnceLock<Box<[NatLogRingShard; NATLOG_SHARDS]>>,
    emitted: CacheAlignedAtomicU64,
    dropped: CacheAlignedAtomicU64,
    dropped_records: CacheAlignedAtomicU64,
    dropped_refusals: CacheAlignedAtomicU64,
    last_pool_exhausted_sec: CacheAlignedAtomicU64,
    drain_cursor: AtomicUsize,
}

impl Default for NatLogRing {
    fn default() -> Self {
        Self::new()
    }
}

impl NatLogRing {
    fn alloc_shards() -> Box<[NatLogRingShard; NATLOG_SHARDS]> {
        let shards: Vec<NatLogRingShard> = (0..NATLOG_SHARDS)
            .map(|_| NatLogRingShard::new())
            .collect();
        shards
            .into_boxed_slice()
            .try_into()
            .expect("NATLOG_SHARDS length mismatch")
    }

    /// Eagerly preallocate all 16×512 event slots at setup for active PBA
    /// attribution producers (zero allocation on worker emission).
    pub(crate) fn new() -> Self {
        let lock = OnceLock::new();
        let _ = lock.set(Self::alloc_shards());
        Self {
            shards: lock,
            emitted: CacheAlignedAtomicU64::new(0),
            dropped: CacheAlignedAtomicU64::new(0),
            dropped_records: CacheAlignedAtomicU64::new(0),
            dropped_refusals: CacheAlignedAtomicU64::new(0),
            last_pool_exhausted_sec: CacheAlignedAtomicU64::new(u64::MAX),
            drain_cursor: AtomicUsize::new(0),
        }
    }

    /// Producer-less empty ring for disabled/placeholder NAT allocators
    /// (#20782): reserves zero event-record capacity.
    pub(crate) fn empty() -> Self {
        Self {
            shards: OnceLock::new(),
            emitted: CacheAlignedAtomicU64::new(0),
            dropped: CacheAlignedAtomicU64::new(0),
            dropped_records: CacheAlignedAtomicU64::new(0),
            dropped_refusals: CacheAlignedAtomicU64::new(0),
            last_pool_exhausted_sec: CacheAlignedAtomicU64::new(u64::MAX),
            drain_cursor: AtomicUsize::new(0),
        }
    }

    /// Control-plane setup helper: ensure shard buffers are allocated before
    /// carrying pending logs or emitting reload-time abandonment records into
    /// a newly disabled successor ring (#20782). Never called on worker fast
    /// paths.
    pub(crate) fn ensure_allocated(&self) -> &[NatLogRingShard; NATLOG_SHARDS] {
        self.shards.get_or_init(Self::alloc_shards)
    }

    #[cfg(test)]
    pub(crate) fn reserved_event_slots(&self) -> usize {
        let Some(shards) = self.shards.get() else {
            return 0;
        };
        shards
            .iter()
            .map(|s| s.inner.lock().unwrap_or_else(|e| e.into_inner()).capacity())
            .sum()
    }

    /// Rate-limited emit for `PoolExhausted` (at most 1 record per second per
    /// pool) so pool exhaustion storms never flood the ring or drop lifecycle
    /// records. Advances monotonically so delayed out-of-order events can
    /// never roll the per-pool clock backwards (#20837).
    pub(crate) fn emit_pool_exhausted_rate_limited(&self, ev: NatLogEvent) {
        let now_sec = ev.timestamp_ns / 1_000_000_000;
        let mut prev = self.last_pool_exhausted_sec.load(Ordering::Relaxed);
        loop {
            if prev != u64::MAX && now_sec <= prev {
                return;
            }
            match self.last_pool_exhausted_sec.compare_exchange_weak(
                prev,
                now_sec,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        self.emit(ev);
    }

    #[inline]
    fn shard_index_for(ev: &NatLogEvent) -> usize {
        let lo = u64::from_le_bytes([
            ev.sub_ip_v6[0],
            ev.sub_ip_v6[1],
            ev.sub_ip_v6[2],
            ev.sub_ip_v6[3],
            ev.sub_ip_v6[4],
            ev.sub_ip_v6[5],
            ev.sub_ip_v6[6],
            ev.sub_ip_v6[7],
        ]);
        let hi = u64::from_le_bytes([
            ev.sub_ip_v6[8],
            ev.sub_ip_v6[9],
            ev.sub_ip_v6[10],
            ev.sub_ip_v6[11],
            ev.sub_ip_v6[12],
            ev.sub_ip_v6[13],
            ev.sub_ip_v6[14],
            ev.sub_ip_v6[15],
        ]);
        let key_hash = pat_mix(
            lo ^ hi.rotate_left(17)
                ^ u64::from(ev.routing_scope).wrapping_mul(0x9e37_79b9_7f4a_7c15),
        );
        (key_hash as usize) & (NATLOG_SHARDS - 1)
    }

    /// Non-blocking emit. Refusal events (`QuotaExceeded`, `PoolExhausted`) may
    /// occupy at most half the shard so they never evict block lifecycle records.
    /// Hashes all 16 bytes of subscriber IPv6 address + routing scope.
    pub(crate) fn emit(&self, ev: NatLogEvent) {
        let is_refusal = ev.kind_enum().is_some_and(NatLogKind::is_refusal);
        let Some(shards) = self.shards.get() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if is_refusal {
                self.dropped_refusals.fetch_add(1, Ordering::Relaxed);
            } else {
                self.dropped_records.fetch_add(1, Ordering::Relaxed);
            }
            return;
        };
        let shard = &shards[Self::shard_index_for(&ev)];
        let cap = if is_refusal {
            NATLOG_SHARD_CAP / 2
        } else {
            NATLOG_SHARD_CAP
        };
        let Ok(mut q) = shard.inner.try_lock() else {
            // Non-blocking: never stall a worker thread on control-plane drain.
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if is_refusal {
                self.dropped_refusals.fetch_add(1, Ordering::Relaxed);
            } else {
                self.dropped_records.fetch_add(1, Ordering::Relaxed);
            }
            return;
        };
        if q.len() >= cap {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if is_refusal {
                self.dropped_refusals.fetch_add(1, Ordering::Relaxed);
            } else {
                self.dropped_records.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        q.push_back(ev);
        self.emitted.fetch_add(1, Ordering::Relaxed);
    }

    /// #20109: re-queue an undelivered event at the front of its shard without
    /// double-counting `emitted` (control-plane write-failure recovery). If the
    /// shard is full, counts the terminal drop and returns `false`.
    pub(crate) fn requeue_front(&self, ev: NatLogEvent) -> bool {
        let shards = self.ensure_allocated();
        let shard = &shards[Self::shard_index_for(&ev)];
        let is_refusal = ev.kind_enum().is_some_and(NatLogKind::is_refusal);
        let mut q = shard.inner.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= NATLOG_SHARD_CAP {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            if is_refusal {
                self.dropped_refusals.fetch_add(1, Ordering::Relaxed);
            } else {
                self.dropped_records.fetch_add(1, Ordering::Relaxed);
            }
            return false;
        }
        q.push_front(ev);
        true
    }

    /// #20018: carry all undrained attribution records and monotonic telemetry
    /// counters from a predecessor pool allocator's ring across a pool edit.
    pub(crate) fn carry_from(&self, prev: &NatLogRing) {
        self.emitted
            .fetch_add(prev.emitted.load(Ordering::Relaxed), Ordering::Relaxed);
        self.dropped
            .fetch_add(prev.dropped.load(Ordering::Relaxed), Ordering::Relaxed);
        self.dropped_records.fetch_add(
            prev.dropped_records.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.dropped_refusals.fetch_add(
            prev.dropped_refusals.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        let Some(prev_shards) = prev.shards.get() else {
            return;
        };
        for idx in 0..NATLOG_SHARDS {
            let drained: Vec<NatLogEvent> = {
                let mut prev_q = prev_shards[idx]
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                prev_q.drain(..).collect()
            };
            if drained.is_empty() {
                continue;
            }
            let next_shards = self.ensure_allocated();
            let mut next_q = next_shards[idx]
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for ev in drained {
                if next_q.len() >= NATLOG_SHARD_CAP {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    if ev.kind_enum().is_some_and(NatLogKind::is_refusal) {
                        self.dropped_refusals.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.dropped_records.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }
                next_q.push_back(ev);
            }
        }
    }

    /// Drain up to `max` buffered attribution events into a Vec (control-plane
    /// only), rotating the starting shard round-robin so high-index shards
    /// never starve when `max` is bounded.
    pub(crate) fn drain(&self, max: usize) -> Vec<NatLogEvent> {
        let Some(shards) = self.shards.get() else {
            return Vec::new();
        };
        let limit = if max == 0 {
            NATLOG_SHARDS * NATLOG_SHARD_CAP
        } else {
            max
        };
        let start = self.drain_cursor.fetch_add(1, Ordering::Relaxed) & (NATLOG_SHARDS - 1);
        let mut out = Vec::new();
        for off in 0..NATLOG_SHARDS {
            if out.len() >= limit {
                break;
            }
            let shard = &shards[(start + off) & (NATLOG_SHARDS - 1)];
            let mut q = shard.inner.lock().unwrap_or_else(|e| e.into_inner());
            while out.len() < limit {
                match q.pop_front() {
                    Some(ev) => out.push(ev),
                    None => break,
                }
            }
        }
        out
    }

    #[inline]
    pub(crate) fn emitted_total(&self) -> u64 {
        self.emitted.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn dropped_total(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}
