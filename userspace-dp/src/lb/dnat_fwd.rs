//! Fixed-capacity, lock-free-reader seqlock forward DNAT affinity tables (#19724).
//!
//! Lazily slab-allocated once per address family via `OnceLock` on first DNAT
//! session creation (zero memory when no DNAT VIPs are active; zero per-packet
//! heap allocations after warmup). Each 4-way 64B-aligned bucket stores atomic
//! packed words guarded by an even/odd seqlock sequence counter and a monotonic
//! session generation (`generation >= 1`) so stalled older bare-SYN inserts can never
//! clobber newer generations.

use super::{DnatReverseKeyV4, DnatReverseKeyV6};
use std::sync::atomic::{AtomicU64, Ordering, fence};

pub(crate) const LB_DNAT_FWD_WAYS: usize = 4;
pub(crate) const LB_DNAT_FWD_BUCKETS_V4: usize = 1 << 15; // 32K * 4 = 131,072 slots
pub(crate) const LB_DNAT_FWD_BUCKETS_V6: usize = 1 << 14; // 16K * 4 = 65,536 slots

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct DnatForwardKeyV4 {
    pub(crate) routing_domain: u32,
    pub(crate) proto: u8,
    pub(crate) client_ip: u32,
    pub(crate) vip_ip: u32,
    pub(crate) client_port: u16,
    pub(crate) vip_port: u16,
}

impl DnatForwardKeyV4 {
    #[inline(always)]
    pub(crate) fn bucket_idx(&self) -> usize {
        let mut h = self.client_ip ^ self.vip_ip.rotate_left(13);
        h ^= ((self.client_port as u32) << 16) | (self.vip_port as u32);
        h ^= self.routing_domain.wrapping_mul(0x27d4_eb2d);
        h ^= (self.proto as u32).wrapping_mul(0x9e37_79b9);
        h ^= h >> 16;
        h = h.wrapping_mul(0x85eb_ca6b);
        h ^= h >> 13;
        (h as usize) & (LB_DNAT_FWD_BUCKETS_V4 - 1)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct DnatForwardKeyV6 {
    pub(crate) routing_domain: u32,
    pub(crate) proto: u8,
    pub(crate) client_ip: [u8; 16],
    pub(crate) vip_ip: [u8; 16],
    pub(crate) client_port: u16,
    pub(crate) vip_port: u16,
}

impl DnatForwardKeyV6 {
    #[inline(always)]
    pub(crate) fn bucket_idx(&self) -> usize {
        // Fold all four 32-bit words of both IPv6 addresses to avoid bucket collisions
        // when clients share identical /64 interface IDs across distinct /64 prefixes.
        let mut h = self.routing_domain.wrapping_mul(0x27d4_eb2d)
            ^ (self.proto as u32).wrapping_mul(0x9e37_79b9)
            ^ (((self.client_port as u32) << 16) | (self.vip_port as u32));
        for i in (0..16).step_by(4) {
            let c = u32::from_be_bytes([
                self.client_ip[i],
                self.client_ip[i + 1],
                self.client_ip[i + 2],
                self.client_ip[i + 3],
            ]);
            let v = u32::from_be_bytes([
                self.vip_ip[i],
                self.vip_ip[i + 1],
                self.vip_ip[i + 2],
                self.vip_ip[i + 3],
            ]);
            h ^= c.wrapping_mul(0x85eb_ca6b).rotate_left((i as u32) + 5);
            h ^= v.wrapping_mul(0xc2b2_ae35).rotate_left((i as u32) + 13);
            h = h.rotate_left(11).wrapping_mul(0x9e37_79b9);
        }
        h ^= h >> 16;
        h = h.wrapping_mul(0x85eb_ca6b);
        h ^= h >> 13;
        (h as usize) & (LB_DNAT_FWD_BUCKETS_V6 - 1)
    }
}

#[inline(always)]
fn u128_from_octets(o: [u8; 16]) -> (u64, u64) {
    (
        u64::from_be_bytes([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]),
        u64::from_be_bytes([o[8], o[9], o[10], o[11], o[12], o[13], o[14], o[15]]),
    )
}

#[inline(always)]
fn octets_from_u64s(hi: u64, lo: u64) -> [u8; 16] {
    let h = hi.to_be_bytes();
    let l = lo.to_be_bytes();
    [
        h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], l[0], l[1], l[2], l[3], l[4], l[5], l[6],
        l[7],
    ]
}

#[derive(Default)]
struct AtomicFwdSlotV4 {
    w0: AtomicU64,
    w1: AtomicU64,
    w2: AtomicU64,
    w3: AtomicU64,
    generation: AtomicU64, // 0 = empty; >= 1 = monotonic reverse entry generation
}

impl AtomicFwdSlotV4 {
    #[inline(always)]
    fn pack(fwd: DnatForwardKeyV4, rkey: DnatReverseKeyV4) -> (u64, u64, u64, u64) {
        let w0 = ((fwd.routing_domain as u64) << 32) | (fwd.client_ip as u64);
        let w1 =
            ((fwd.vip_ip as u64) << 32) | ((fwd.client_port as u64) << 16) | (fwd.vip_port as u64);
        let w2 = ((rkey.backend_ip as u64) << 32) | (rkey.client_ip as u64);
        let w3 = ((fwd.proto as u64) << 32)
            | ((rkey.backend_port as u64) << 16)
            | (rkey.client_port as u64);
        (w0, w1, w2, w3)
    }

    #[inline(always)]
    fn unpack(w0: u64, w1: u64, w2: u64, w3: u64) -> (DnatForwardKeyV4, DnatReverseKeyV4) {
        let routing_domain = (w0 >> 32) as u32;
        let proto = (w3 >> 32) as u8;
        let fwd = DnatForwardKeyV4 {
            routing_domain,
            proto,
            client_ip: w0 as u32,
            vip_ip: (w1 >> 32) as u32,
            client_port: (w1 >> 16) as u16,
            vip_port: w1 as u16,
        };
        let rkey = DnatReverseKeyV4 {
            routing_domain,
            proto,
            backend_ip: (w2 >> 32) as u32,
            client_ip: w2 as u32,
            backend_port: (w3 >> 16) as u16,
            client_port: w3 as u16,
        };
        (fwd, rkey)
    }

    #[inline(always)]
    fn store(&self, w0: u64, w1: u64, w2: u64, w3: u64, generation: u64) {
        self.w0.store(w0, Ordering::Relaxed);
        self.w1.store(w1, Ordering::Relaxed);
        self.w2.store(w2, Ordering::Relaxed);
        self.w3.store(w3, Ordering::Relaxed);
        self.generation.store(generation, Ordering::Relaxed);
    }
}

/// Cache-line-aligned 4-way seqlock bucket for lock-free IPv4 forward DNAT affinity (#19724).
#[repr(align(64))]
pub(crate) struct DnatFwdBucketV4 {
    seq: AtomicU64,
    slots: [AtomicFwdSlotV4; LB_DNAT_FWD_WAYS],
}

impl DnatFwdBucketV4 {
    pub(crate) fn alloc_table() -> Box<[Self; LB_DNAT_FWD_BUCKETS_V4]> {
        let mut v = Vec::with_capacity(LB_DNAT_FWD_BUCKETS_V4);
        for _ in 0..LB_DNAT_FWD_BUCKETS_V4 {
            v.push(Self {
                seq: AtomicU64::new(0),
                slots: std::array::from_fn(|_| AtomicFwdSlotV4::default()),
            });
        }
        v.into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact LB_DNAT_FWD_BUCKETS_V4"))
    }

    #[inline(always)]
    fn lock(&self) -> u64 {
        loop {
            let s = self.seq.load(Ordering::Relaxed);
            if (s & 1) == 0
                && self
                    .seq
                    .compare_exchange_weak(s, s + 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                fence(Ordering::Release);
                return s;
            }
            std::hint::spin_loop();
        }
    }

    #[inline(always)]
    fn unlock(&self, old_even_seq: u64) {
        self.seq
            .store(old_even_seq.wrapping_add(2), Ordering::Release);
    }

    #[inline]
    pub(crate) fn read_match(&self, fwd: DnatForwardKeyV4) -> Option<(DnatReverseKeyV4, u64)> {
        let want_w0 = ((fwd.routing_domain as u64) << 32) | (fwd.client_ip as u64);
        let want_w1 =
            ((fwd.vip_ip as u64) << 32) | ((fwd.client_port as u64) << 16) | (fwd.vip_port as u64);
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let mut found = None;
            for slot in &self.slots {
                let generation = slot.generation.load(Ordering::Relaxed);
                if generation == 0 {
                    continue;
                }
                if slot.w0.load(Ordering::Relaxed) == want_w0
                    && slot.w1.load(Ordering::Relaxed) == want_w1
                {
                    let w3 = slot.w3.load(Ordering::Relaxed);
                    if ((w3 >> 32) as u8) == fwd.proto {
                        let w2 = slot.w2.load(Ordering::Relaxed);
                        let (_, rkey) = AtomicFwdSlotV4::unpack(want_w0, want_w1, w2, w3);
                        found = Some((rkey, generation));
                        break;
                    }
                }
            }
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == s1 {
                return found;
            }
        }
    }

    pub(crate) fn snapshot_non_empty(
        &self,
    ) -> (
        [(DnatForwardKeyV4, DnatReverseKeyV4, u64); LB_DNAT_FWD_WAYS],
        usize,
    ) {
        let mut out = [(
            DnatForwardKeyV4::default(),
            DnatReverseKeyV4::default(),
            0u64,
        ); LB_DNAT_FWD_WAYS];
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let mut n = 0usize;
            for slot in &self.slots {
                let generation = slot.generation.load(Ordering::Relaxed);
                if generation == 0 {
                    continue;
                }
                let (fwd, rkey) = AtomicFwdSlotV4::unpack(
                    slot.w0.load(Ordering::Relaxed),
                    slot.w1.load(Ordering::Relaxed),
                    slot.w2.load(Ordering::Relaxed),
                    slot.w3.load(Ordering::Relaxed),
                );
                out[n] = (fwd, rkey, generation);
                n += 1;
            }
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == s1 {
                return (out, n);
            }
        }
    }

    pub(crate) fn insert(&self, fwd: DnatForwardKeyV4, rkey: DnatReverseKeyV4, generation: u64) {
        let (w0, w1, w2, w3) = AtomicFwdSlotV4::pack(fwd, rkey);
        let s = self.lock();
        let mut target = 0usize;
        let mut min_gen = u64::MAX;
        for (i, slot) in self.slots.iter().enumerate() {
            let cur_gen = slot.generation.load(Ordering::Relaxed);
            if cur_gen == 0 {
                if min_gen != 0 {
                    target = i;
                    min_gen = 0;
                }
                continue;
            }
            if slot.w0.load(Ordering::Relaxed) == w0
                && slot.w1.load(Ordering::Relaxed) == w1
                && ((slot.w3.load(Ordering::Relaxed) >> 32) as u8) == fwd.proto
            {
                // Monotonic generation guard: never let a stalled older bare-SYN clobber a newer generation.
                if cur_gen < generation {
                    slot.store(w0, w1, w2, w3, generation);
                }
                self.unlock(s);
                return;
            }
            if cur_gen < min_gen {
                min_gen = cur_gen;
                target = i;
            }
        }
        self.slots[target].store(w0, w1, w2, w3, generation);
        self.unlock(s);
    }

    pub(crate) fn remove_if_matches(
        &self,
        fwd: DnatForwardKeyV4,
        expected_rkey: DnatReverseKeyV4,
        expected_gen: u64,
    ) {
        let (w0, w1, w2, w3) = AtomicFwdSlotV4::pack(fwd, expected_rkey);
        let s = self.lock();
        for slot in &self.slots {
            if slot.generation.load(Ordering::Relaxed) == expected_gen
                && slot.w0.load(Ordering::Relaxed) == w0
                && slot.w1.load(Ordering::Relaxed) == w1
                && slot.w2.load(Ordering::Relaxed) == w2
                && slot.w3.load(Ordering::Relaxed) == w3
            {
                slot.generation.store(0, Ordering::Relaxed);
                break;
            }
        }
        self.unlock(s);
    }

    pub(crate) fn clear(&self) {
        let s = self.lock();
        for slot in &self.slots {
            slot.generation.store(0, Ordering::Relaxed);
        }
        self.unlock(s);
    }
}

#[derive(Default)]
struct AtomicFwdSlotV6 {
    meta0: AtomicU64,
    meta1: AtomicU64,
    client_hi: AtomicU64,
    client_lo: AtomicU64,
    vip_hi: AtomicU64,
    vip_lo: AtomicU64,
    be_hi: AtomicU64,
    be_lo: AtomicU64,
    rclient_hi: AtomicU64,
    rclient_lo: AtomicU64,
    generation: AtomicU64,
}

impl AtomicFwdSlotV6 {
    #[inline(always)]
    fn pack(fwd: DnatForwardKeyV6, rkey: DnatReverseKeyV6) -> [u64; 10] {
        let meta0 = ((fwd.routing_domain as u64) << 32)
            | ((fwd.client_port as u64) << 16)
            | (fwd.vip_port as u64);
        let meta1 = ((fwd.proto as u64) << 32)
            | ((rkey.backend_port as u64) << 16)
            | (rkey.client_port as u64);
        let (c_hi, c_lo) = u128_from_octets(fwd.client_ip);
        let (v_hi, v_lo) = u128_from_octets(fwd.vip_ip);
        let (b_hi, b_lo) = u128_from_octets(rkey.backend_ip);
        let (rc_hi, rc_lo) = u128_from_octets(rkey.client_ip);
        [
            meta0, meta1, c_hi, c_lo, v_hi, v_lo, b_hi, b_lo, rc_hi, rc_lo,
        ]
    }

    #[inline(always)]
    fn unpack(w: [u64; 10]) -> (DnatForwardKeyV6, DnatReverseKeyV6) {
        let routing_domain = (w[0] >> 32) as u32;
        let proto = (w[1] >> 32) as u8;
        let fwd = DnatForwardKeyV6 {
            routing_domain,
            proto,
            client_ip: octets_from_u64s(w[2], w[3]),
            vip_ip: octets_from_u64s(w[4], w[5]),
            client_port: (w[0] >> 16) as u16,
            vip_port: w[0] as u16,
        };
        let rkey = DnatReverseKeyV6 {
            routing_domain,
            proto,
            backend_ip: octets_from_u64s(w[6], w[7]),
            client_ip: octets_from_u64s(w[8], w[9]),
            backend_port: (w[1] >> 16) as u16,
            client_port: w[1] as u16,
        };
        (fwd, rkey)
    }

    #[inline(always)]
    fn store(&self, w: [u64; 10], generation: u64) {
        self.meta0.store(w[0], Ordering::Relaxed);
        self.meta1.store(w[1], Ordering::Relaxed);
        self.client_hi.store(w[2], Ordering::Relaxed);
        self.client_lo.store(w[3], Ordering::Relaxed);
        self.vip_hi.store(w[4], Ordering::Relaxed);
        self.vip_lo.store(w[5], Ordering::Relaxed);
        self.be_hi.store(w[6], Ordering::Relaxed);
        self.be_lo.store(w[7], Ordering::Relaxed);
        self.rclient_hi.store(w[8], Ordering::Relaxed);
        self.rclient_lo.store(w[9], Ordering::Relaxed);
        self.generation.store(generation, Ordering::Relaxed);
    }

    #[inline(always)]
    fn load_words(&self) -> [u64; 10] {
        [
            self.meta0.load(Ordering::Relaxed),
            self.meta1.load(Ordering::Relaxed),
            self.client_hi.load(Ordering::Relaxed),
            self.client_lo.load(Ordering::Relaxed),
            self.vip_hi.load(Ordering::Relaxed),
            self.vip_lo.load(Ordering::Relaxed),
            self.be_hi.load(Ordering::Relaxed),
            self.be_lo.load(Ordering::Relaxed),
            self.rclient_hi.load(Ordering::Relaxed),
            self.rclient_lo.load(Ordering::Relaxed),
        ]
    }
}

/// Cache-line-aligned 4-way seqlock bucket for lock-free IPv6 forward DNAT affinity (#19724).
#[repr(align(64))]
pub(crate) struct DnatFwdBucketV6 {
    seq: AtomicU64,
    slots: [AtomicFwdSlotV6; LB_DNAT_FWD_WAYS],
}

impl DnatFwdBucketV6 {
    pub(crate) fn alloc_table() -> Box<[Self; LB_DNAT_FWD_BUCKETS_V6]> {
        let mut v = Vec::with_capacity(LB_DNAT_FWD_BUCKETS_V6);
        for _ in 0..LB_DNAT_FWD_BUCKETS_V6 {
            v.push(Self {
                seq: AtomicU64::new(0),
                slots: std::array::from_fn(|_| AtomicFwdSlotV6::default()),
            });
        }
        v.into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact LB_DNAT_FWD_BUCKETS_V6"))
    }

    #[inline(always)]
    fn lock(&self) -> u64 {
        loop {
            let s = self.seq.load(Ordering::Relaxed);
            if (s & 1) == 0
                && self
                    .seq
                    .compare_exchange_weak(s, s + 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                fence(Ordering::Release);
                return s;
            }
            std::hint::spin_loop();
        }
    }

    #[inline(always)]
    fn unlock(&self, old_even_seq: u64) {
        self.seq
            .store(old_even_seq.wrapping_add(2), Ordering::Release);
    }

    #[inline]
    pub(crate) fn read_match(&self, fwd: DnatForwardKeyV6) -> Option<(DnatReverseKeyV6, u64)> {
        let want_meta0 = ((fwd.routing_domain as u64) << 32)
            | ((fwd.client_port as u64) << 16)
            | (fwd.vip_port as u64);
        let (c_hi, c_lo) = u128_from_octets(fwd.client_ip);
        let (v_hi, v_lo) = u128_from_octets(fwd.vip_ip);
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let mut found = None;
            for slot in &self.slots {
                let generation = slot.generation.load(Ordering::Relaxed);
                if generation == 0 {
                    continue;
                }
                if slot.meta0.load(Ordering::Relaxed) == want_meta0
                    && slot.client_hi.load(Ordering::Relaxed) == c_hi
                    && slot.client_lo.load(Ordering::Relaxed) == c_lo
                    && slot.vip_hi.load(Ordering::Relaxed) == v_hi
                    && slot.vip_lo.load(Ordering::Relaxed) == v_lo
                {
                    let meta1 = slot.meta1.load(Ordering::Relaxed);
                    if ((meta1 >> 32) as u8) == fwd.proto {
                        let rkey = DnatReverseKeyV6 {
                            routing_domain: fwd.routing_domain,
                            proto: fwd.proto,
                            backend_ip: octets_from_u64s(
                                slot.be_hi.load(Ordering::Relaxed),
                                slot.be_lo.load(Ordering::Relaxed),
                            ),
                            client_ip: octets_from_u64s(
                                slot.rclient_hi.load(Ordering::Relaxed),
                                slot.rclient_lo.load(Ordering::Relaxed),
                            ),
                            backend_port: (meta1 >> 16) as u16,
                            client_port: meta1 as u16,
                        };
                        found = Some((rkey, generation));
                        break;
                    }
                }
            }
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == s1 {
                return found;
            }
        }
    }

    pub(crate) fn snapshot_non_empty(
        &self,
    ) -> (
        [(DnatForwardKeyV6, DnatReverseKeyV6, u64); LB_DNAT_FWD_WAYS],
        usize,
    ) {
        let mut out = [(
            DnatForwardKeyV6::default(),
            DnatReverseKeyV6::default(),
            0u64,
        ); LB_DNAT_FWD_WAYS];
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let mut n = 0usize;
            for slot in &self.slots {
                let generation = slot.generation.load(Ordering::Relaxed);
                if generation == 0 {
                    continue;
                }
                let (fwd, rkey) = AtomicFwdSlotV6::unpack(slot.load_words());
                out[n] = (fwd, rkey, generation);
                n += 1;
            }
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == s1 {
                return (out, n);
            }
        }
    }

    pub(crate) fn insert(&self, fwd: DnatForwardKeyV6, rkey: DnatReverseKeyV6, generation: u64) {
        let w = AtomicFwdSlotV6::pack(fwd, rkey);
        let s = self.lock();
        let mut target = 0usize;
        let mut min_gen = u64::MAX;
        for (i, slot) in self.slots.iter().enumerate() {
            let cur_gen = slot.generation.load(Ordering::Relaxed);
            if cur_gen == 0 {
                if min_gen != 0 {
                    target = i;
                    min_gen = 0;
                }
                continue;
            }
            if slot.meta0.load(Ordering::Relaxed) == w[0]
                && ((slot.meta1.load(Ordering::Relaxed) >> 32) as u8) == fwd.proto
                && slot.client_hi.load(Ordering::Relaxed) == w[2]
                && slot.client_lo.load(Ordering::Relaxed) == w[3]
                && slot.vip_hi.load(Ordering::Relaxed) == w[4]
                && slot.vip_lo.load(Ordering::Relaxed) == w[5]
            {
                if cur_gen < generation {
                    slot.store(w, generation);
                }
                self.unlock(s);
                return;
            }
            if cur_gen < min_gen {
                min_gen = cur_gen;
                target = i;
            }
        }
        self.slots[target].store(w, generation);
        self.unlock(s);
    }

    pub(crate) fn remove_if_matches(
        &self,
        fwd: DnatForwardKeyV6,
        expected_rkey: DnatReverseKeyV6,
        expected_gen: u64,
    ) {
        let w = AtomicFwdSlotV6::pack(fwd, expected_rkey);
        let s = self.lock();
        for slot in &self.slots {
            if slot.generation.load(Ordering::Relaxed) == expected_gen && slot.load_words() == w {
                slot.generation.store(0, Ordering::Relaxed);
                break;
            }
        }
        self.unlock(s);
    }

    pub(crate) fn clear(&self) {
        let s = self.lock();
        for slot in &self.slots {
            slot.generation.store(0, Ordering::Relaxed);
        }
        self.unlock(s);
    }
}
