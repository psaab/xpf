// #12989 / #20447: SipHash vs production keyed wymix cost. Baseline is std
// DefaultHasher (SipHash-1-3, unkeyed) — cheaper than the replaced
// production SipHash-2-4 keyed hasher, so deltas are conservative.
// Mirrors the current production `HotPathSeededState` / `KeyedFxHasher` in
// `src/hot_hash_seed.rs` (pre-mixed initial state, per-seed odd secret,
// 128-bit `wymix` folds, and `KEYED_FX_FINISH_SALT` finalization) because
// `xpf-userspace-dp` is a binary-only crate. Workload: the placements that
// profiled hot — 40-byte steering row, v6 5-tuple bytes, single u64 shard key.
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::collections::hash_map::DefaultHasher;
use std::hash::{BuildHasher, Hasher};
use std::hint::black_box;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline(always)]
const fn wymix(a: u64, b: u64) -> u64 {
    let p = (a as u128) * (b as u128);
    (p as u64) ^ ((p >> 64) as u64)
}

const KEYED_FX_FINISH_SALT: u64 = 0x8ebc_6af0_9c88_c6e2;

#[derive(Clone, Copy)]
struct HotPathSeededState {
    initial_state: u64,
}

impl HotPathSeededState {
    #[inline]
    const fn new(seed: u64) -> Self {
        Self {
            initial_state: splitmix64(seed ^ 0xa076_1d64_78bd_642f),
        }
    }

    #[inline(always)]
    const fn secret(&self) -> u64 {
        (self.initial_state ^ 0xe703_7ed1_a0b4_28db) | 1
    }
}

struct KeyedFxHasher {
    state: u64,
    secret: u64,
}

impl KeyedFxHasher {
    #[inline(always)]
    fn fold(&mut self, chunk: u64) {
        self.state = wymix(self.state ^ chunk, self.secret);
    }
}

impl Hasher for KeyedFxHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        wymix(self.state, self.secret ^ KEYED_FX_FINISH_SALT)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                self.fold(u64::from_le_bytes(arr));
            }
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rem.len()].copy_from_slice(rem);
            self.fold(u64::from_le_bytes(tail) ^ (rem.len() as u64));
        }
    }

    #[inline]
    fn write_u8(&mut self, n: u8) {
        self.fold(n as u64);
    }

    #[inline]
    fn write_u16(&mut self, n: u16) {
        self.fold(n as u64);
    }

    #[inline]
    fn write_u32(&mut self, n: u32) {
        self.fold(n as u64);
    }

    #[inline]
    fn write_u64(&mut self, n: u64) {
        self.fold(n);
    }

    #[inline]
    fn write_usize(&mut self, n: usize) {
        self.fold(n as u64);
    }
}

impl BuildHasher for HotPathSeededState {
    type Hasher = KeyedFxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        KeyedFxHasher {
            state: self.initial_state,
            secret: self.secret(),
        }
    }
}

fn bench_hot_hash(c: &mut Criterion) {
    let keyed = HotPathSeededState::new(42);
    let row = [0xA5u8; 40];
    let tuple = [0x5Au8; 37];
    let mut g = c.benchmark_group("hot_hash");
    g.throughput(Throughput::Elements(1));
    g.bench_function("siphash_row40", |b| {
        b.iter(|| {
            let mut h = DefaultHasher::new();
            h.write(black_box(&row));
            black_box(h.finish())
        })
    });
    g.bench_function("keyedfx_row40", |b| {
        b.iter(|| black_box(keyed.hash_one(black_box(&row))))
    });
    g.bench_function("siphash_tuple37", |b| {
        b.iter(|| {
            let mut h = DefaultHasher::new();
            h.write(black_box(&tuple));
            black_box(h.finish())
        })
    });
    g.bench_function("keyedfx_tuple37", |b| {
        b.iter(|| black_box(keyed.hash_one(black_box(&tuple))))
    });
    g.bench_function("siphash_u64", |b| {
        b.iter(|| {
            let mut h = DefaultHasher::new();
            h.write_u64(black_box(0xdead_beef));
            black_box(h.finish())
        })
    });
    g.bench_function("keyedfx_u64", |b| {
        b.iter(|| black_box(keyed.hash_one(black_box(0xdead_beefu64))))
    });
    g.finish();
}
criterion_group!(benches, bench_hot_hash);
criterion_main!(benches);
