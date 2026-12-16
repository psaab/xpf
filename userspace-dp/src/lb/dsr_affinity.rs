//! Lock-free-reader 4-way seqlock shared DSR flow-affinity table (#20034, #20032).
//!
//! Lazily allocated via `OnceLock` on first DSR flow commit (zero bytes when
//! no DSR VIPs are active; zero heap allocations on the packet path).
//!
//! Why it exists alongside the per-worker 4-way `WorkerLbFlowCache`:
//! 1. **Cross-worker RSS & drain durability (#20034):** An established DSR TCP
//!    flow that shifts RX queues or overflows a worker cache set stays pinned to
//!    its draining (`weight == 0`) backend for up to 7440s (RFC 5382 REQ-5) and
//!    through client FIN half-close (120s closing TTL), invalidating immediately
//!    on TCP RST.
//! 2. **ICMP PTB / Frag-Needed delivery (#20032):** An ICMP error addressed to a
//!    DSR VIP can land on ANY RSS worker; this lock-free table resolves the
//!    quoted 5-tuple to the exact pinned backend without creating new state.
//! 3. **Zero steady-state atomic contention:** Steady-state DSR packets hit the
//!    thread-local `WorkerLbFlowCache`; callers only write here on cache miss,
//!    TCP state transition, RST invalidation, or periodic 30s keepalive refresh.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering, fence};

use super::flow_cache::{
    LB_FLOW_CACHE_IDLE_NS, LB_FLOW_CACHE_TCP_ESTABLISHED_IDLE_NS, LbFlowKeyV4, LbFlowKeyV6,
};

const WAYS: usize = 4;
const BUCKETS_V4: usize = 1 << 14; // 16K * 4 = 65,536 slots
const BUCKETS_V6: usize = 1 << 13; //  8K * 4 = 32,768 slots
const MAX_SEQLOCK_RETRIES: usize = 8;

/// Minimum interval between steady-state shared keepalive touches (30 seconds).
pub(crate) const LB_DSR_SHARED_REFRESH_NS: u64 = 30 * 1_000_000_000;

/// Bit 63 of `meta_ts` encodes `established_tcp`; bits 0..63 store `last_seen_ns`
/// (masked to 63 bits; 0 = empty slot).
const ESTABLISHED_BIT: u64 = 1u64 << 63;
const TS_MASK: u64 = !ESTABLISHED_BIT;

#[inline(always)]
fn pack_meta(now_ns: u64, established_tcp: bool) -> u64 {
    let ts = (now_ns & TS_MASK).max(1);
    if established_tcp {
        ts | ESTABLISHED_BIT
    } else {
        ts
    }
}

#[inline(always)]
fn is_meta_live(meta: u64, now_ns: u64) -> bool {
    if meta == 0 {
        return false;
    }
    let est = (meta & ESTABLISHED_BIT) != 0;
    let last_ns = meta & TS_MASK;
    let ttl = if est {
        LB_FLOW_CACHE_TCP_ESTABLISHED_IDLE_NS
    } else {
        LB_FLOW_CACHE_IDLE_NS
    };
    now_ns.saturating_sub(last_ns) <= ttl
}

#[inline(always)]
fn bucket_idx_v4(key: &LbFlowKeyV4) -> usize {
    let mut h = key.src_ip ^ key.dst_ip.rotate_left(13);
    h ^= ((key.src_port as u32) << 16) | (key.dst_port as u32);
    h ^= key.routing_domain.wrapping_mul(0x27d4_eb2d);
    h ^= (key.proto as u32).wrapping_mul(0x9e37_79b9);
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    (h as usize) & (BUCKETS_V4 - 1)
}

#[inline(always)]
fn bucket_idx_v6(key: &LbFlowKeyV6) -> usize {
    let mut h = key.routing_domain.wrapping_mul(0x27d4_eb2d)
        ^ (key.proto as u32).wrapping_mul(0x9e37_79b9)
        ^ (((key.src_port as u32) << 16) | (key.dst_port as u32));
    for i in (0..16).step_by(4) {
        let s = u32::from_be_bytes([
            key.src_ip[i],
            key.src_ip[i + 1],
            key.src_ip[i + 2],
            key.src_ip[i + 3],
        ]);
        let d = u32::from_be_bytes([
            key.dst_ip[i],
            key.dst_ip[i + 1],
            key.dst_ip[i + 2],
            key.dst_ip[i + 3],
        ]);
        h ^= s.wrapping_mul(0x85eb_ca6b).rotate_left((i as u32) + 5);
        h ^= d.wrapping_mul(0xc2b2_ae35).rotate_left((i as u32) + 13);
        h = h.rotate_left(11).wrapping_mul(0x9e37_79b9);
    }
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    (h as usize) & (BUCKETS_V6 - 1)
}

#[inline(always)]
fn octets_to_u64s(o: [u8; 16]) -> (u64, u64) {
    (
        u64::from_be_bytes([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]),
        u64::from_be_bytes([o[8], o[9], o[10], o[11], o[12], o[13], o[14], o[15]]),
    )
}

#[inline(always)]
fn u64s_to_octets(hi: u64, lo: u64) -> [u8; 16] {
    let h = hi.to_be_bytes();
    let l = lo.to_be_bytes();
    [
        h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], l[0], l[1], l[2], l[3], l[4], l[5], l[6],
        l[7],
    ]
}

#[derive(Default)]
struct DsrSlotV4 {
    w0: AtomicU64, // (routing_domain << 32) | src_ip
    w1: AtomicU64, // (dst_ip << 32) | (src_port << 16) | dst_port
    w2: AtomicU64, // (proto << 32) | backend_ip
    meta_ts: AtomicU64,
}

impl DsrSlotV4 {
    #[inline(always)]
    fn pack_key(k: LbFlowKeyV4) -> (u64, u64) {
        (
            ((k.routing_domain as u64) << 32) | (k.src_ip as u64),
            ((k.dst_ip as u64) << 32) | ((k.src_port as u64) << 16) | (k.dst_port as u64),
        )
    }
}

#[repr(align(64))]
struct DsrBucketV4 {
    seq: AtomicU64,
    slots: [DsrSlotV4; WAYS],
}

const _: () = assert!(std::mem::align_of::<DsrBucketV4>() == 64);
const _: () = assert!(std::mem::size_of::<DsrBucketV4>() == 192);

impl Default for DsrBucketV4 {
    fn default() -> Self {
        Self {
            seq: AtomicU64::new(0),
            slots: std::array::from_fn(|_| DsrSlotV4::default()),
        }
    }
}

impl DsrBucketV4 {
    fn alloc_table() -> Box<[Self; BUCKETS_V4]> {
        let mut v = Vec::with_capacity(BUCKETS_V4);
        for _ in 0..BUCKETS_V4 {
            v.push(Self::default());
        }
        v.into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact BUCKETS_V4"))
    }

    #[inline(always)]
    fn lock_write(&self) -> u64 {
        loop {
            let s = self.seq.load(Ordering::Relaxed);
            if (s & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let odd = s.wrapping_add(1);
            if self
                .seq
                .compare_exchange_weak(s, odd, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                // Pair with reader's Acquire load of `seq` so relaxed slot writes
                // cannot be reordered before the odd sequence becomes visible.
                fence(Ordering::Release);
                return odd;
            }
        }
    }

    #[inline(always)]
    fn unlock_write(&self, odd: u64) {
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    #[inline]
    fn lookup(&self, key: LbFlowKeyV4, now_ns: u64) -> Option<Ipv4Addr> {
        let (want0, want1) = DsrSlotV4::pack_key(key);
        let want_proto = key.proto as u64;
        for _ in 0..MAX_SEQLOCK_RETRIES {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let mut found = None;
            for slot in &self.slots {
                let meta = slot.meta_ts.load(Ordering::Relaxed);
                if meta == 0 {
                    continue;
                }
                if slot.w0.load(Ordering::Relaxed) == want0
                    && slot.w1.load(Ordering::Relaxed) == want1
                {
                    let w2 = slot.w2.load(Ordering::Relaxed);
                    if (w2 >> 32) == want_proto && is_meta_live(meta, now_ns) {
                        found = Some(Ipv4Addr::from(w2 as u32));
                        break;
                    }
                }
            }
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == s1 {
                return found;
            }
        }
        None
    }

    fn upsert(&self, key: LbFlowKeyV4, backend: Ipv4Addr, established_tcp: bool, now_ns: u64) {
        let (w0, w1) = DsrSlotV4::pack_key(key);
        let w2 = ((key.proto as u64) << 32) | (u32::from(backend) as u64);
        let new_meta = pack_meta(now_ns, established_tcp);
        let odd = self.lock_write();

        let mut target = None;
        for (i, slot) in self.slots.iter().enumerate() {
            let meta = slot.meta_ts.load(Ordering::Relaxed);
            if meta != 0
                && slot.w0.load(Ordering::Relaxed) == w0
                && slot.w1.load(Ordering::Relaxed) == w1
                && (slot.w2.load(Ordering::Relaxed) >> 32) == key.proto as u64
            {
                target = Some(i);
                break;
            }
        }
        let idx = target.unwrap_or_else(|| {
            let mut victim = 0usize;
            let mut best_prio = u8::MAX;
            let mut oldest_ts = u64::MAX;
            for (i, slot) in self.slots.iter().enumerate() {
                let meta = slot.meta_ts.load(Ordering::Relaxed);
                if !is_meta_live(meta, now_ns) {
                    return i;
                }
                let prio = if (meta & ESTABLISHED_BIT) != 0 { 2 } else { 1 };
                let ts = meta & TS_MASK;
                if prio < best_prio || (prio == best_prio && ts < oldest_ts) {
                    best_prio = prio;
                    oldest_ts = ts;
                    victim = i;
                }
            }
            victim
        });
        self.slots[idx].w0.store(w0, Ordering::Relaxed);
        self.slots[idx].w1.store(w1, Ordering::Relaxed);
        self.slots[idx].w2.store(w2, Ordering::Relaxed);
        self.slots[idx].meta_ts.store(new_meta, Ordering::Relaxed);
        self.unlock_write(odd);
    }

    fn invalidate(&self, key: LbFlowKeyV4) {
        let (w0, w1) = DsrSlotV4::pack_key(key);
        let want_proto = key.proto as u64;
        let odd = self.lock_write();
        for slot in &self.slots {
            if slot.meta_ts.load(Ordering::Relaxed) != 0
                && slot.w0.load(Ordering::Relaxed) == w0
                && slot.w1.load(Ordering::Relaxed) == w1
                && (slot.w2.load(Ordering::Relaxed) >> 32) == want_proto
            {
                slot.meta_ts.store(0, Ordering::Relaxed);
                break;
            }
        }
        self.unlock_write(odd);
    }
}

#[derive(Default)]
struct DsrSlotV6 {
    src_hi: AtomicU64,
    src_lo: AtomicU64,
    dst_hi: AtomicU64,
    dst_lo: AtomicU64,
    be_hi: AtomicU64,
    be_lo: AtomicU64,
    ports_dom: AtomicU64, // (routing_domain << 32) | (src_port << 16) | dst_port
    proto_word: AtomicU64,
    meta_ts: AtomicU64,
}

#[repr(align(64))]
struct DsrBucketV6 {
    seq: AtomicU64,
    slots: [DsrSlotV6; WAYS],
}

const _: () = assert!(std::mem::align_of::<DsrBucketV6>() == 64);
const _: () = assert!(std::mem::size_of::<DsrBucketV6>() == 320);

impl Default for DsrBucketV6 {
    fn default() -> Self {
        Self {
            seq: AtomicU64::new(0),
            slots: std::array::from_fn(|_| DsrSlotV6::default()),
        }
    }
}

impl DsrBucketV6 {
    fn alloc_table() -> Box<[Self; BUCKETS_V6]> {
        let mut v = Vec::with_capacity(BUCKETS_V6);
        for _ in 0..BUCKETS_V6 {
            v.push(Self::default());
        }
        v.into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact BUCKETS_V6"))
    }

    #[inline(always)]
    fn lock_write(&self) -> u64 {
        loop {
            let s = self.seq.load(Ordering::Relaxed);
            if (s & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let odd = s.wrapping_add(1);
            if self
                .seq
                .compare_exchange_weak(s, odd, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                // Pair with reader's Acquire load of `seq` so relaxed slot writes
                // cannot be reordered before the odd sequence becomes visible.
                fence(Ordering::Release);
                return odd;
            }
        }
    }

    #[inline(always)]
    fn unlock_write(&self, odd: u64) {
        self.seq.store(odd.wrapping_add(1), Ordering::Release);
    }

    #[inline]
    fn lookup(&self, key: LbFlowKeyV6, now_ns: u64) -> Option<Ipv6Addr> {
        let (sh, sl) = octets_to_u64s(key.src_ip);
        let (dh, dl) = octets_to_u64s(key.dst_ip);
        let pd = ((key.routing_domain as u64) << 32)
            | ((key.src_port as u64) << 16)
            | (key.dst_port as u64);
        let pr = key.proto as u64;
        for _ in 0..MAX_SEQLOCK_RETRIES {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let mut found = None;
            for slot in &self.slots {
                let meta = slot.meta_ts.load(Ordering::Relaxed);
                if meta == 0 {
                    continue;
                }
                if slot.ports_dom.load(Ordering::Relaxed) == pd
                    && slot.proto_word.load(Ordering::Relaxed) == pr
                    && slot.src_hi.load(Ordering::Relaxed) == sh
                    && slot.src_lo.load(Ordering::Relaxed) == sl
                    && slot.dst_hi.load(Ordering::Relaxed) == dh
                    && slot.dst_lo.load(Ordering::Relaxed) == dl
                    && is_meta_live(meta, now_ns)
                {
                    let be = u64s_to_octets(
                        slot.be_hi.load(Ordering::Relaxed),
                        slot.be_lo.load(Ordering::Relaxed),
                    );
                    found = Some(Ipv6Addr::from(be));
                    break;
                }
            }
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == s1 {
                return found;
            }
        }
        None
    }

    fn upsert(&self, key: LbFlowKeyV6, backend: Ipv6Addr, established_tcp: bool, now_ns: u64) {
        let (sh, sl) = octets_to_u64s(key.src_ip);
        let (dh, dl) = octets_to_u64s(key.dst_ip);
        let (bh, bl) = octets_to_u64s(backend.octets());
        let pd = ((key.routing_domain as u64) << 32)
            | ((key.src_port as u64) << 16)
            | (key.dst_port as u64);
        let pr = key.proto as u64;
        let new_meta = pack_meta(now_ns, established_tcp);
        let odd = self.lock_write();

        let mut target = None;
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.meta_ts.load(Ordering::Relaxed) != 0
                && slot.ports_dom.load(Ordering::Relaxed) == pd
                && slot.proto_word.load(Ordering::Relaxed) == pr
                && slot.src_hi.load(Ordering::Relaxed) == sh
                && slot.src_lo.load(Ordering::Relaxed) == sl
                && slot.dst_hi.load(Ordering::Relaxed) == dh
                && slot.dst_lo.load(Ordering::Relaxed) == dl
            {
                target = Some(i);
                break;
            }
        }
        let idx = target.unwrap_or_else(|| {
            let mut victim = 0usize;
            let mut best_prio = u8::MAX;
            let mut oldest_ts = u64::MAX;
            for (i, slot) in self.slots.iter().enumerate() {
                let meta = slot.meta_ts.load(Ordering::Relaxed);
                if !is_meta_live(meta, now_ns) {
                    return i;
                }
                let prio = if (meta & ESTABLISHED_BIT) != 0 { 2 } else { 1 };
                let ts = meta & TS_MASK;
                if prio < best_prio || (prio == best_prio && ts < oldest_ts) {
                    best_prio = prio;
                    oldest_ts = ts;
                    victim = i;
                }
            }
            victim
        });
        self.slots[idx].src_hi.store(sh, Ordering::Relaxed);
        self.slots[idx].src_lo.store(sl, Ordering::Relaxed);
        self.slots[idx].dst_hi.store(dh, Ordering::Relaxed);
        self.slots[idx].dst_lo.store(dl, Ordering::Relaxed);
        self.slots[idx].be_hi.store(bh, Ordering::Relaxed);
        self.slots[idx].be_lo.store(bl, Ordering::Relaxed);
        self.slots[idx].ports_dom.store(pd, Ordering::Relaxed);
        self.slots[idx].proto_word.store(pr, Ordering::Relaxed);
        self.slots[idx].meta_ts.store(new_meta, Ordering::Relaxed);
        self.unlock_write(odd);
    }

    fn invalidate(&self, key: LbFlowKeyV6) {
        let (sh, sl) = octets_to_u64s(key.src_ip);
        let (dh, dl) = octets_to_u64s(key.dst_ip);
        let pd = ((key.routing_domain as u64) << 32)
            | ((key.src_port as u64) << 16)
            | (key.dst_port as u64);
        let pr = key.proto as u64;
        let odd = self.lock_write();
        for slot in &self.slots {
            if slot.meta_ts.load(Ordering::Relaxed) != 0
                && slot.ports_dom.load(Ordering::Relaxed) == pd
                && slot.proto_word.load(Ordering::Relaxed) == pr
                && slot.src_hi.load(Ordering::Relaxed) == sh
                && slot.src_lo.load(Ordering::Relaxed) == sl
                && slot.dst_hi.load(Ordering::Relaxed) == dh
                && slot.dst_lo.load(Ordering::Relaxed) == dl
            {
                slot.meta_ts.store(0, Ordering::Relaxed);
                break;
            }
        }
        self.unlock_write(odd);
    }
}

#[derive(Default)]
pub(crate) struct LbDsrAffinityStore {
    v4: OnceLock<Box<[DsrBucketV4; BUCKETS_V4]>>,
    v6: OnceLock<Box<[DsrBucketV6; BUCKETS_V6]>>,
}

impl LbDsrAffinityStore {
    #[inline]
    pub(crate) fn lookup_v4(&self, key: LbFlowKeyV4, now_ns: u64) -> Option<Ipv4Addr> {
        let table = self.v4.get()?;
        table[bucket_idx_v4(&key)].lookup(key, now_ns)
    }

    #[inline]
    pub(crate) fn upsert_v4(
        &self,
        key: LbFlowKeyV4,
        backend: Ipv4Addr,
        established_tcp: bool,
        now_ns: u64,
    ) {
        let table = self.v4.get_or_init(DsrBucketV4::alloc_table);
        table[bucket_idx_v4(&key)].upsert(key, backend, established_tcp, now_ns);
    }

    #[inline]
    pub(crate) fn invalidate_v4(&self, key: LbFlowKeyV4) {
        if let Some(table) = self.v4.get() {
            table[bucket_idx_v4(&key)].invalidate(key);
        }
    }

    #[inline]
    pub(crate) fn lookup_v6(&self, key: LbFlowKeyV6, now_ns: u64) -> Option<Ipv6Addr> {
        let table = self.v6.get()?;
        table[bucket_idx_v6(&key)].lookup(key, now_ns)
    }

    #[inline]
    pub(crate) fn upsert_v6(
        &self,
        key: LbFlowKeyV6,
        backend: Ipv6Addr,
        established_tcp: bool,
        now_ns: u64,
    ) {
        let table = self.v6.get_or_init(DsrBucketV6::alloc_table);
        table[bucket_idx_v6(&key)].upsert(key, backend, established_tcp, now_ns);
    }

    #[inline]
    pub(crate) fn invalidate_v6(&self, key: LbFlowKeyV6) {
        if let Some(table) = self.v6.get() {
            table[bucket_idx_v6(&key)].invalidate(key);
        }
    }
}
