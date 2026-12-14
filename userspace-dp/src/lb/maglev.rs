//! Deterministic weighted Maglev consistent hashing (M = 65537 prime).
//!
//! Each backend is identified by its stable IP address (IPv4 `u32` or a
//! deterministic 32-bit hash of its IPv6 address), never a volatile slice or
//! adjacency index. Two independent salted avalanche mixes generate each
//! backend's `(offset, skip)` permutation over `[0, M)`. Because `M` is prime
//! and `skip in [1, M - 1]`, `gcd(skip, M) == 1`, guaranteeing every backend
//! visits all `M` slots without repetition.
//!
//! Backends with `weight == 0` are excluded from the lookup table (graceful
//! drain): new flows will never select them, while existing flows pinned in
//! per-worker flow-affinity caches continue hitting them until they close or
//! the backend is removed.

use rustc_hash::FxHashMap;
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Default Maglev lookup table size. Prime so every `skip in 1..MAGLEV_M`
/// generates a full permutation of `[0, MAGLEV_M)`.
pub(crate) const MAGLEV_M: usize = 65537;

/// Maximum permitted Maglev table size (bounds memory and build latency).
pub(crate) const MAGLEV_MAX_M: usize = 65537;

const MAGLEV_SALT_OFFSET: u32 = 0xdead_beef;
const MAGLEV_SALT_SKIP: u32 = 0x1234_5678;

/// Deterministic primality test for Maglev table size validation.
/// A composite `m` would allow `gcd(skip, m) > 1`, causing an infinite loop
/// during permutation probing when a backend's cycle misses remaining empty slots.
pub(crate) fn is_prime(n: usize) -> bool {
    if n < 2 {
        return false;
    }
    if n == 2 || n == 3 {
        return true;
    }
    if n % 2 == 0 || n % 3 == 0 {
        return false;
    }
    let mut d = 5usize;
    while d.saturating_mul(d) <= n {
        if n % d == 0 || n % (d + 2) == 0 {
            return false;
        }
        d += 6;
    }
    true
}

/// Validate a caller-supplied Maglev table size (0 means default `MAGLEV_M`).
pub(crate) fn validate_table_size(table_size: usize) -> Result<usize, String> {
    if table_size == 0 {
        return Ok(MAGLEV_M);
    }
    if table_size < 2 || table_size > MAGLEV_MAX_M {
        return Err(format!(
            "LB table_size {table_size} out of range (must be prime in 2..={MAGLEV_MAX_M})"
        ));
    }
    if !is_prime(table_size) {
        return Err(format!(
            "LB table_size {table_size} must be prime (composite sizes violate Maglev permutation coverage)"
        ));
    }
    Ok(table_size)
}

/// Deterministic Murmur3/SplitMix32-style avalanche mixer.
/// Never depends on per-boot entropy so every worker and node builds
/// byte-identical Maglev tables for the same backend set.
#[inline(always)]
pub(crate) fn mix_u32(mut x: u32, salt: u32) -> u32 {
    x ^= salt;
    x = x.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 13;
    x = x.wrapping_mul(0xc2b2_ae35);
    x ^= x >> 16;
    x
}

#[inline(always)]
fn mix_step(mut acc: u32, word: u32) -> u32 {
    acc ^= word
        .wrapping_mul(0xcc9e_2d51)
        .rotate_left(15)
        .wrapping_mul(0x1b87_3593);
    acc = acc
        .rotate_left(13)
        .wrapping_mul(5)
        .wrapping_add(0xe654_6b64);
    acc
}

#[inline(always)]
fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

/// Stable 32-bit Maglev backend identity for an IPv4 address.
#[inline(always)]
pub(crate) fn maglev_id_v4(addr: Ipv4Addr) -> u32 {
    u32::from(addr)
}

/// Stable 32-bit Maglev backend identity for an IPv6 address.
#[inline(always)]
pub(crate) fn maglev_id_v6(addr: Ipv6Addr) -> u32 {
    let octets = addr.octets();
    let w0 = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
    let w1 = u32::from_be_bytes([octets[4], octets[5], octets[6], octets[7]]);
    let w2 = u32::from_be_bytes([octets[8], octets[9], octets[10], octets[11]]);
    let w3 = u32::from_be_bytes([octets[12], octets[13], octets[14], octets[15]]);
    let mut h = 0x9e37_79b9u32;
    h = mix_step(h, w0);
    h = mix_step(h, w1);
    h = mix_step(h, w2);
    h = mix_step(h, w3);
    fmix32(h ^ 16)
}

/// Deterministic 5-tuple flow hash for IPv4 (used to index both the Maglev
/// lookup table and the per-worker direct-mapped flow-affinity cache).
#[inline(always)]
pub(crate) fn flow_hash_v4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, proto: u8) -> u32 {
    let mut h = 0x243f_6a88u32;
    h = mix_step(h, u32::from(src));
    h = mix_step(h, u32::from(dst));
    h = mix_step(h, ((sport as u32) << 16) | (dport as u32));
    h = mix_step(h, proto as u32);
    fmix32(h ^ 13)
}

/// Deterministic 5-tuple flow hash for IPv6.
#[inline(always)]
pub(crate) fn flow_hash_v6(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, proto: u8) -> u32 {
    let s = src.octets();
    let d = dst.octets();
    let mut h = 0x243f_6a88u32;
    h = mix_step(h, u32::from_be_bytes([s[0], s[1], s[2], s[3]]));
    h = mix_step(h, u32::from_be_bytes([s[4], s[5], s[6], s[7]]));
    h = mix_step(h, u32::from_be_bytes([s[8], s[9], s[10], s[11]]));
    h = mix_step(h, u32::from_be_bytes([s[12], s[13], s[14], s[15]]));
    h = mix_step(h, u32::from_be_bytes([d[0], d[1], d[2], d[3]]));
    h = mix_step(h, u32::from_be_bytes([d[4], d[5], d[6], d[7]]));
    h = mix_step(h, u32::from_be_bytes([d[8], d[9], d[10], d[11]]));
    h = mix_step(h, u32::from_be_bytes([d[12], d[13], d[14], d[15]]));
    h = mix_step(h, ((sport as u32) << 16) | (dport as u32));
    h = mix_step(h, proto as u32);
    fmix32(h ^ 37)
}

struct BackendPerm {
    idx: u16,
    offset: u64,
    skip: u64,
    next: u64,
    weight: u64,
}

#[derive(Clone, Copy, Debug)]
struct MaglevTurn {
    perm_pos: usize,
    claimed: u64,
    weight: u64,
}

impl Ord for MaglevTurn {
    #[inline(always)]
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap on exact Webster / Sainte-Laguë priority `(2 * claimed + 1) / weight`,
        // tie-broken by ascending `perm_pos` so equal weights preserve classic Maglev
        // round order without starving small-weight backends when sum(weights) > m (#19716).
        // Max product: (2 * MAGLEV_MAX_M + 1) * u16::MAX = 131_075 * 65_535 << u64::MAX.
        let lhs = (2 * self.claimed + 1) * other.weight;
        let rhs = (2 * other.claimed + 1) * self.weight;
        rhs.cmp(&lhs)
            .then_with(|| other.perm_pos.cmp(&self.perm_pos))
    }
}

impl PartialOrd for MaglevTurn {
    #[inline(always)]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for MaglevTurn {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for MaglevTurn {}

/// Build a weighted Maglev lookup table of default prime size `MAGLEV_M` (65537).
/// Returns `None` when no backend has `weight > 0`.
#[cfg(test)]
pub(crate) fn build_maglev_table(ids: &[u32], weights: &[u16]) -> Option<Arc<[u16]>> {
    build_maglev_table_with_size(ids, weights, MAGLEV_M)
}

/// Build a weighted Maglev lookup table with a caller-chosen prime table size `m`.
/// `ids[i]` is the backend's stable 32-bit identity; `weights[i] == 0` marks a
/// drained backend excluded from new-flow selection.
/// Returns `None` if `m` is not a prime in `2..=MAGLEV_MAX_M` or no backend has `weight > 0`.
pub(crate) fn build_maglev_table_with_size(
    ids: &[u32],
    weights: &[u16],
    m: usize,
) -> Option<Arc<[u16]>> {
    if m < 2
        || m > MAGLEV_MAX_M
        || !is_prime(m)
        || ids.len() != weights.len()
        || ids.is_empty()
        || ids.len() > u16::MAX as usize
    {
        return None;
    }

    let m64 = m as u64;
    let m_minus_1 = (m - 1) as u64;
    let mut perms = Vec::with_capacity(ids.len());
    for (i, (&id, &w)) in ids.iter().zip(weights.iter()).enumerate() {
        if w == 0 {
            continue;
        }
        let offset = (mix_u32(id, MAGLEV_SALT_OFFSET) as u64) % m64;
        let skip = ((mix_u32(id, MAGLEV_SALT_SKIP) as u64) % m_minus_1) + 1;
        perms.push(BackendPerm {
            idx: i as u16,
            offset,
            skip,
            next: 0,
            weight: w as u64,
        });
    }
    if perms.is_empty() {
        return None;
    }

    const EMPTY: u16 = u16::MAX;
    let mut table = vec![EMPTY; m];
    let mut heap = BinaryHeap::with_capacity(perms.len());
    for (perm_pos, p) in perms.iter().enumerate() {
        heap.push(MaglevTurn {
            perm_pos,
            claimed: 0,
            weight: p.weight,
        });
    }
    for _ in 0..m {
        let mut top = heap.peek_mut().expect("non-empty Maglev heap");
        let p = &mut perms[top.perm_pos];
        loop {
            let slot = ((p.offset + p.next * p.skip) % m64) as usize;
            p.next += 1;
            if table[slot] == EMPTY {
                table[slot] = p.idx;
                break;
            }
        }
        top.claimed += 1;
    }
    Some(Arc::from(table))
}

struct CachedTable {
    table: Option<Arc<[u16]>>,
    used: bool,
}

/// Off-hot-path cache deduplicating identical Maglev tables across VIPs and
/// backend sync generations. A VIP whose ordered `(id, weight)` list did not
/// change reuses its existing `Arc<[u16]>` in O(N) without rebuilding 65537 slots.
#[derive(Default)]
pub(crate) struct MaglevTableCache {
    tables: FxHashMap<Vec<u8>, CachedTable>,
    builds: u64,
}

impl MaglevTableCache {
    pub(crate) fn get_or_build(
        &mut self,
        ids: &[u32],
        weights: &[u16],
        table_size: usize,
    ) -> Option<Arc<[u16]>> {
        let mut key = Vec::with_capacity(8 + ids.len() * 6);
        key.extend_from_slice(&(table_size as u64).to_le_bytes());
        for (&id, &w) in ids.iter().zip(weights.iter()) {
            key.extend_from_slice(&id.to_le_bytes());
            key.extend_from_slice(&w.to_le_bytes());
        }
        if let Some(entry) = self.tables.get_mut(&key) {
            entry.used = true;
            return entry.table.clone();
        }
        let built = build_maglev_table_with_size(ids, weights, table_size);
        self.builds += 1;
        self.tables.insert(
            key,
            CachedTable {
                table: built.clone(),
                used: true,
            },
        );
        built
    }

    pub(crate) fn sweep(&mut self) {
        self.tables.retain(|_, entry| {
            if entry.used {
                entry.used = false;
                true
            } else {
                false
            }
        });
    }

    #[cfg(test)]
    pub(crate) fn builds(&self) -> u64 {
        self.builds
    }
}
