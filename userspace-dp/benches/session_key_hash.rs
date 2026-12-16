// Perf #14300 / #20447: SessionKey hash cost — derived (typed write_*
// sequence) vs current production compact word-packed `SessionKey::hash`
// (3 `write_u64` words for IPv4, 6 `write_u64` words for IPv6, no 49-byte
// zeroed stack image), under BOTH std SipHash and the current production
// `HotPathSeededState` / `KeyedFxHasher` (`wymix` fold with pre-mixed
// initial state, per-seed odd secret, and `KEYED_FX_FINISH_SALT`).
//
// Mirrors `src/hot_hash_seed.rs` (`HotPathSeededState` / `KeyedFxHasher`) and
// `src/session/key.rs` (`SessionKey::hash`) because `xpf-userspace-dp` is a
// binary-only crate (same pattern as `hot_hash.rs` / `session_table.rs`).
// Exploratory — prints only, never gates (see `session_table.rs` #5190 banner).
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use std::hash::{BuildHasher, Hasher};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
    fn build_hasher(&self) -> KeyedFxHasher {
        KeyedFxHasher {
            state: self.initial_state,
            secret: self.secret(),
        }
    }
}

// Derived SessionKey hash baseline: af, proto, IpAddr, IpAddr, sport, dport,
// discriminator (enum discriminant via write_isize), routing_domain.
fn hash_derived<H: Hasher>(state: &mut H, v6: bool) {
    state.write_u8(if v6 { 10 } else { 2 }); // AF_INET6 / AF_INET
    state.write_u8(6); // protocol TCP
    if v6 {
        state.write_u8(1);
        state.write(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        state.write_u8(1);
        state.write(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
    } else {
        state.write_u8(0);
        state.write(&Ipv4Addr::new(10, 0, 0, 1).octets());
        state.write_u8(0);
        state.write(&Ipv4Addr::new(10, 0, 0, 2).octets());
    }
    state.write_u16(1234);
    state.write_u16(80);
    state.write_isize(0); // TunnelDiscriminator::None
    state.write_u32(0); // routing_domain
}

// Mirrors production `SessionKey::hash` in `src/session/key.rs`: compact
// 3-word `write_u64` path for IPv4 and 6-word `write_u64` path for IPv6.
fn hash_manual<H: Hasher>(state: &mut H, v6: bool) {
    let addr_family: u8 = if v6 { 10 } else { 2 };
    let protocol: u8 = 6;
    let src_port: u16 = 1234;
    let dst_port: u16 = 80;
    let routing_domain: u32 = 0;
    let (disc_tag, disc_val) = (0u8, 0u32); // TunnelDiscriminator::None
    let (src_ip, dst_ip): (IpAddr, IpAddr) = if v6 {
        (
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        )
    } else {
        (
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        )
    };
    let ports_domain = (src_port as u64)
        | ((dst_port as u64) << 16)
        | ((routing_domain as u64) << 32);
    let meta_base = (addr_family as u64)
        | ((protocol as u64) << 8)
        | ((disc_tag as u64) << 16)
        | ((disc_val as u64) << 32);
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let w0 = (u32::from_le_bytes(src.octets()) as u64)
                | ((u32::from_le_bytes(dst.octets()) as u64) << 32);
            state.write_u64(w0);
            state.write_u64(ports_domain);
            state.write_u64(meta_base | (0x44u64 << 24));
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let s = src.octets();
            let d = dst.octets();
            state.write_u64(u64::from_le_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ]));
            state.write_u64(u64::from_le_bytes([
                s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15],
            ]));
            state.write_u64(u64::from_le_bytes([
                d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
            ]));
            state.write_u64(u64::from_le_bytes([
                d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15],
            ]));
            state.write_u64(ports_domain);
            state.write_u64(meta_base | (0x66u64 << 24));
        }
        _ => {}
    }
}

fn bench(c: &mut Criterion) {
    let keyed = HotPathSeededState::new(42);
    let mut g = c.benchmark_group("session_key_hash");
    g.throughput(Throughput::Elements(1));
    for v6 in [false, true] {
        let fam = if v6 { "v6" } else { "v4" };
        g.bench_function(format!("derived_keyedfx_{fam}"), |b| {
            b.iter(|| {
                let mut h = keyed.build_hasher();
                hash_derived(&mut h, black_box(v6));
                black_box(h.finish())
            })
        });
        g.bench_function(format!("manual_keyedfx_{fam}"), |b| {
            b.iter(|| {
                let mut h = keyed.build_hasher();
                hash_manual(&mut h, black_box(v6));
                black_box(h.finish())
            })
        });
        g.bench_function(format!("derived_siphash_{fam}"), |b| {
            b.iter(|| {
                let mut h = std::collections::hash_map::DefaultHasher::new();
                hash_derived(&mut h, black_box(v6));
                black_box(h.finish())
            })
        });
        g.bench_function(format!("manual_siphash_{fam}"), |b| {
            b.iter(|| {
                let mut h = std::collections::hash_map::DefaultHasher::new();
                hash_manual(&mut h, black_box(v6));
                black_box(h.finish())
            })
        });
    }
    g.finish();
}
criterion_group!(benches, bench);
criterion_main!(benches);
