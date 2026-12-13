// #19584: microbenchmark pinning sub-50ns lookup latency for the lock-free
// 16-8-8 IPv4 and 16-8-...-8 IPv6 GeoIP multibit tries (country u16 & ASN u32).
use arc_swap::ArcSwap;
use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::hint::black_box;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

struct CountryTrieV4 {
    root: Box<[u32; 65536]>,
    plies: Box<[[u32; 256]]>,
}

impl CountryTrieV4 {
    fn build(entries: &[(u32, u8, u16)]) -> Self {
        let mut buckets: [Vec<(u32, u16)>; 33] = std::array::from_fn(|_| Vec::new());
        for &(addr, plen, val) in entries {
            let masked = if plen == 0 {
                0
            } else if plen >= 32 {
                addr
            } else {
                addr & (!0u32 << (32 - plen))
            };
            buckets[plen as usize].push((masked, val));
        }
        let mut root = vec![0u32; 65536].into_boxed_slice();
        let mut plies: Vec<[u32; 256]> = Vec::new();
        for (plen, bucket) in buckets.iter().enumerate() {
            let plen = plen as u8;
            for &(prefix, val) in bucket {
                let leaf = u32::from(val) << 1;
                if plen <= 16 {
                    let span = 1usize << (16 - plen);
                    let base = (prefix >> 16) as usize;
                    root[base..base + span].fill(leaf);
                } else if plen <= 24 {
                    let p = ensure_child_u32(&mut root[(prefix >> 16) as usize], &mut plies);
                    let span = 1usize << (24 - plen);
                    let base = ((prefix >> 8) & 0xff) as usize;
                    plies[p][base..base + span].fill(leaf);
                } else {
                    let p1 = ensure_child_u32(&mut root[(prefix >> 16) as usize], &mut plies);
                    let mut slot = plies[p1][((prefix >> 8) & 0xff) as usize];
                    let p2 = ensure_child_u32(&mut slot, &mut plies);
                    plies[p1][((prefix >> 8) & 0xff) as usize] = slot;
                    let span = 1usize << (32 - plen);
                    let base = (prefix & 0xff) as usize;
                    plies[p2][base..base + span].fill(leaf);
                }
            }
        }
        Self {
            root: root.try_into().unwrap(),
            plies: plies.into_boxed_slice(),
        }
    }

    #[inline(always)]
    fn lookup(&self, ip: u32) -> u16 {
        let mut l = self.root[(ip >> 16) as usize];
        if l & 1 == 0 {
            return (l >> 1) as u16;
        }
        l = self.plies[(l >> 1) as usize][((ip >> 8) & 0xff) as usize];
        if l & 1 == 0 {
            return (l >> 1) as u16;
        }
        (self.plies[(l >> 1) as usize][(ip & 0xff) as usize] >> 1) as u16
    }
}

struct CountryTrieV6 {
    root: Box<[u32; 65536]>,
    plies: Box<[[u32; 256]]>,
}

impl CountryTrieV6 {
    fn build(entries: &[([u8; 16], u8, u16)]) -> Self {
        let mut buckets: Vec<Vec<([u8; 16], u16)>> = (0..=128).map(|_| Vec::new()).collect();
        for &(addr, plen, val) in entries {
            buckets[plen as usize].push((addr, val));
        }
        let mut root = vec![0u32; 65536].into_boxed_slice();
        let mut plies: Vec<[u32; 256]> = Vec::new();
        for (plen, bucket) in buckets.iter().enumerate() {
            let plen = plen as u8;
            for &(prefix, val) in bucket {
                let leaf = u32::from(val) << 1;
                let r = (usize::from(prefix[0]) << 8) | usize::from(prefix[1]);
                if plen <= 16 {
                    let span = 1usize << (16 - plen);
                    root[r..r + span].fill(leaf);
                    continue;
                }
                let mut p = ensure_child_u32(&mut root[r], &mut plies);
                let mut lvl = 2usize;
                while ((lvl + 1) * 8) < plen as usize {
                    let b = usize::from(prefix[lvl]);
                    let mut slot = plies[p][b];
                    let next = ensure_child_u32(&mut slot, &mut plies);
                    plies[p][b] = slot;
                    p = next;
                    lvl += 1;
                }
                let span = 1usize << (((lvl + 1) * 8) - plen as usize);
                let base = usize::from(prefix[lvl]);
                plies[p][base..base + span].fill(leaf);
            }
        }
        Self {
            root: root.try_into().unwrap(),
            plies: plies.into_boxed_slice(),
        }
    }

    #[inline(always)]
    fn lookup(&self, ip: &[u8; 16]) -> u16 {
        let mut l = self.root[(usize::from(ip[0]) << 8) | usize::from(ip[1])];
        let mut lvl = 2usize;
        while (l & 1) == 1 && lvl < 16 {
            l = self.plies[(l >> 1) as usize][usize::from(ip[lvl])];
            lvl += 1;
        }
        (l >> 1) as u16
    }
}

#[inline]
fn ensure_child_u32(slot: &mut u32, plies: &mut Vec<[u32; 256]>) -> usize {
    let cur = *slot;
    if cur & 1 == 1 {
        return (cur >> 1) as usize;
    }
    let idx = plies.len();
    plies.push([cur; 256]);
    *slot = ((idx as u32) << 1) | 1;
    idx
}

#[inline]
fn ensure_child_u64(slot: &mut u64, plies: &mut Vec<[u64; 256]>) -> usize {
    let cur = *slot;
    if cur & 1 == 1 {
        return (cur >> 1) as usize;
    }
    let idx = plies.len();
    plies.push([cur; 256]);
    *slot = ((idx as u64) << 1) | 1;
    idx
}

struct AsnTrieV4 {
    root: Box<[u64; 65536]>,
    plies: Box<[[u64; 256]]>,
}

impl AsnTrieV4 {
    fn build(entries: &[(u32, u8, u32)]) -> Self {
        let mut buckets: [Vec<(u32, u32)>; 33] = std::array::from_fn(|_| Vec::new());
        for &(addr, plen, val) in entries {
            let masked = if plen == 0 {
                0
            } else if plen >= 32 {
                addr
            } else {
                addr & (!0u32 << (32 - plen))
            };
            buckets[plen as usize].push((masked, val));
        }
        let mut root = vec![0u64; 65536].into_boxed_slice();
        let mut plies: Vec<[u64; 256]> = Vec::new();
        for (plen, bucket) in buckets.iter().enumerate() {
            let plen = plen as u8;
            for &(prefix, val) in bucket {
                let leaf = u64::from(val) << 1;
                if plen <= 16 {
                    let span = 1usize << (16 - plen);
                    let base = (prefix >> 16) as usize;
                    root[base..base + span].fill(leaf);
                } else if plen <= 24 {
                    let p = ensure_child_u64(&mut root[(prefix >> 16) as usize], &mut plies);
                    let span = 1usize << (24 - plen);
                    let base = ((prefix >> 8) & 0xff) as usize;
                    plies[p][base..base + span].fill(leaf);
                } else {
                    let p1 = ensure_child_u64(&mut root[(prefix >> 16) as usize], &mut plies);
                    let mut slot = plies[p1][((prefix >> 8) & 0xff) as usize];
                    let p2 = ensure_child_u64(&mut slot, &mut plies);
                    plies[p1][((prefix >> 8) & 0xff) as usize] = slot;
                    let span = 1usize << (32 - plen);
                    let base = (prefix & 0xff) as usize;
                    plies[p2][base..base + span].fill(leaf);
                }
            }
        }
        Self {
            root: root.try_into().unwrap(),
            plies: plies.into_boxed_slice(),
        }
    }

    #[inline(always)]
    fn lookup(&self, ip: u32) -> u32 {
        let mut l = self.root[(ip >> 16) as usize];
        if l & 1 == 0 {
            return (l >> 1) as u32;
        }
        l = self.plies[(l >> 1) as usize][((ip >> 8) & 0xff) as usize];
        if l & 1 == 0 {
            return (l >> 1) as u32;
        }
        (self.plies[(l >> 1) as usize][(ip & 0xff) as usize] >> 1) as u32
    }
}

struct AsnTrieV6 {
    root: Box<[u64; 65536]>,
    plies: Box<[[u64; 256]]>,
}

impl AsnTrieV6 {
    fn build(entries: &[([u8; 16], u8, u32)]) -> Self {
        let mut buckets: Vec<Vec<([u8; 16], u32)>> = (0..=128).map(|_| Vec::new()).collect();
        for &(addr, plen, val) in entries {
            buckets[plen as usize].push((addr, val));
        }
        let mut root = vec![0u64; 65536].into_boxed_slice();
        let mut plies: Vec<[u64; 256]> = Vec::new();
        for (plen, bucket) in buckets.iter().enumerate() {
            let plen = plen as u8;
            for &(prefix, val) in bucket {
                let leaf = u64::from(val) << 1;
                let r = (usize::from(prefix[0]) << 8) | usize::from(prefix[1]);
                if plen <= 16 {
                    let span = 1usize << (16 - plen);
                    root[r..r + span].fill(leaf);
                    continue;
                }
                let mut p = ensure_child_u64(&mut root[r], &mut plies);
                let mut lvl = 2usize;
                while ((lvl + 1) * 8) < plen as usize {
                    let b = usize::from(prefix[lvl]);
                    let mut slot = plies[p][b];
                    let next = ensure_child_u64(&mut slot, &mut plies);
                    plies[p][b] = slot;
                    p = next;
                    lvl += 1;
                }
                let span = 1usize << (((lvl + 1) * 8) - plen as usize);
                let base = usize::from(prefix[lvl]);
                plies[p][base..base + span].fill(leaf);
            }
        }
        Self {
            root: root.try_into().unwrap(),
            plies: plies.into_boxed_slice(),
        }
    }

    #[inline(always)]
    fn lookup(&self, ip: &[u8; 16]) -> u32 {
        let mut l = self.root[(usize::from(ip[0]) << 8) | usize::from(ip[1])];
        let mut lvl = 2usize;
        while (l & 1) == 1 && lvl < 16 {
            l = self.plies[(l >> 1) as usize][usize::from(ip[lvl])];
            lvl += 1;
        }
        (l >> 1) as u32
    }
}

struct BenchTable {
    c4: CountryTrieV4,
    c6: CountryTrieV6,
    a4: AsnTrieV4,
    a6: AsnTrieV6,
}

fn bench_geoip_lookup(c: &mut Criterion) {
    let mut e4 = Vec::with_capacity(65536);
    let mut ae4 = Vec::with_capacity(65536);
    for i in 0u32..65536 {
        let a = ((i >> 8) & 0x7f) as u8 + 1;
        let b = (i & 0xff) as u8;
        let c_oct = ((i >> 4) & 0xf0) as u8;
        let ip = u32::from(Ipv4Addr::new(a, b, c_oct, 0));
        let plen = match i % 4 {
            0 => 16,
            1 => 24,
            2 => 28,
            _ => 32,
        };
        e4.push((ip, plen, 0x5553));
        ae4.push((ip, plen, 13335 + i));
    }
    let mut e6 = Vec::with_capacity(16384);
    let mut ae6 = Vec::with_capacity(16384);
    for i in 0u32..16384 {
        let mut oct = [0u8; 16];
        oct[0] = 0x20;
        oct[1] = 0x01;
        oct[2] = (((i >> 8) & 0x7f) as u8) | 0x01;
        oct[3] = (i & 0xff) as u8;
        oct[4] = (i & 0x0f) as u8;
        let plen = if i % 2 == 0 { 32 } else { 48 };
        e6.push((oct, plen, 0x4a50));
        ae6.push((oct, plen, 64500 + i));
    }
    let handle = ArcSwap::from_pointee(BenchTable {
        c4: CountryTrieV4::build(&e4),
        c6: CountryTrieV6::build(&e6),
        a4: AsnTrieV4::build(&ae4),
        a6: AsnTrieV6::build(&ae6),
    });

    let q4: Vec<u32> = (0u32..1024)
        .map(|i| {
            u32::from(Ipv4Addr::new(
                ((i >> 4) & 0x7f) as u8 + 1,
                (i & 0xff) as u8,
                0x20,
                1,
            ))
        })
        .collect();
    let q6: Vec<[u8; 16]> = (0u32..1024)
        .map(|i| {
            let mut oct = [0u8; 16];
            oct[0] = 0x20;
            oct[1] = 0x01;
            oct[2] = (((i >> 8) & 0x7f) as u8) | 0x01;
            oct[3] = (i & 0xff) as u8;
            oct[4] = (i & 0x0f) as u8;
            oct[15] = 1;
            Ipv6Addr::from(oct).octets()
        })
        .collect();

    let mut g = c.benchmark_group("geoip_lookup");
    g.throughput(Throughput::Elements(1));
    let mut idx = 0usize;
    g.bench_function("arcswap_country_v4_65k", |b| {
        b.iter(|| {
            let ip = black_box(q4[idx & 1023]);
            idx = idx.wrapping_add(1);
            let tbl = handle.load();
            black_box(tbl.c4.lookup(ip))
        })
    });
    g.bench_function("arcswap_country_v6_16k", |b| {
        b.iter(|| {
            let ip = black_box(&q6[idx & 1023]);
            idx = idx.wrapping_add(1);
            let tbl = handle.load();
            black_box(tbl.c6.lookup(ip))
        })
    });
    g.bench_function("arcswap_asn_v4_65k", |b| {
        b.iter(|| {
            let ip = black_box(q4[idx & 1023]);
            idx = idx.wrapping_add(1);
            let tbl = handle.load();
            black_box(tbl.a4.lookup(ip))
        })
    });
    g.bench_function("arcswap_asn_v6_16k", |b| {
        b.iter(|| {
            let ip = black_box(&q6[idx & 1023]);
            idx = idx.wrapping_add(1);
            let tbl = handle.load();
            black_box(tbl.a6.lookup(ip))
        })
    });
    let _keep: Arc<BenchTable> = handle.load_full();
    g.finish();
}

criterion_group!(benches, bench_geoip_lookup);
criterion_main!(benches);
