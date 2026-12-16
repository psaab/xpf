//! Lock-free multibit trie lookup tables for GeoIP country (ISO 3166-1 alpha-2)
//! and Autonomous System Number (32-bit ASN) matching on the packet fast path.
//!
//! # Architecture
//! - **IPv4**: 16-8-8 multibit trie (`Box<[S; 65536]>` root + contiguous
//!   `Box<[[S; 256]]>` plies). 1 memory load for `/0../16`, 2 loads for
//!   `/17../24`, 3 loads for `/25../32`. Zero pointer chasing per ply, zero
//!   allocations, and compile-time fixed array sizes so LLVM elides leaf bounds
//!   checks.
//! - **IPv6**: 16-8-...-8 multibit trie (`Box<[S; 65536]>` root + contiguous
//!   `Box<[[S; 256]]>` plies, 1 byte per level past `/16`). IPv6 transition
//!   ranges (`::ffff:0:0/96`, `2002::/16` 6to4, `2001::/32` Teredo) extract
//!   the embedded IPv4 address and delegate to the IPv4 trie, mirroring
//!   MaxMind MMDB search-tree aliases without triplicating memory.
//! - **Slot encodings**:
//!   - Country tries use `u32` slots (`val << 1` for `u16` country ID,
//!     `idx << 1 | 1` for child ply index): 256 KiB root, 1 KiB per ply.
//!   - ASN tries use `u64` slots (`u64::from(asn) << 1` for full 32-bit ASN
//!     `0..=u32::MAX`, `idx << 1 | 1` for child ply index): preserves all 32
//!     bits including RFC 6996 4-byte private ASNs (`4200000000..4294967294`)
//!     without truncation or an extra indirection table.
//! - **Atomic swap**: [`GeoTableHandle`] wraps `Arc<ArcSwap<GeoTable>>`.
//!   Database reloads compile the new immutable table off the fast path and
//!   publish it with a single atomic store: zero locks, zero allocations, zero
//!   packet drops, and zero session resets.
//! - **Zero fast-path cost when unused**: policies and filter terms carry a
//!   precomputed `has_geo_match` flag (and filters carry `has_geo_match_terms`);
//!   when false, neither `ArcSwap::load` nor the tries are ever touched.

use arc_swap::{ArcSwap, Guard};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[cfg(test)]
mod tests;

/// Sentinel value indicating no country code is known for an address.
pub(crate) const COUNTRY_UNKNOWN: u16 = 0;

/// Sentinel value indicating no ASN is known for an address.
pub(crate) const ASN_UNKNOWN: u32 = 0;

/// Pack a two-letter ASCII ISO 3166-1 alpha-2 country code into a compact `u16`
/// (`(hi as u16) << 8 | (lo as u16)`), uppercasing ASCII letters.
/// Returns `None` if `s` is not two ASCII letters.
#[inline]
pub(crate) fn pack_country_code(s: &str) -> Option<u16> {
    let b = s.as_bytes();
    if b.len() != 2 {
        return None;
    }
    let hi = b[0].to_ascii_uppercase();
    let lo = b[1].to_ascii_uppercase();
    if !hi.is_ascii_uppercase() || !lo.is_ascii_uppercase() {
        return None;
    }
    Some((u16::from(hi) << 8) | u16::from(lo))
}

/// Unpack a packed `u16` country code back to two ASCII bytes (`b"--"` if 0).
#[cfg(test)]
#[inline]
pub(crate) fn unpack_country_code(code: u16) -> [u8; 2] {
    if code == COUNTRY_UNKNOWN {
        *b"--"
    } else {
        [(code >> 8) as u8, (code & 0xff) as u8]
    }
}

/// 16-8-8 multibit trie storing `u16` country codes in `u32` slots.
#[derive(Debug)]
struct CountryTrieV4 {
    root: Box<[u32; 65536]>,
    plies: Box<[[u32; 256]]>,
}

impl CountryTrieV4 {
    fn try_build(entries: &[(u32, u8, u16)]) -> Result<Option<Self>, String> {
        if entries.is_empty() {
            return Ok(None);
        }
        // Counting sort shortest-prefix-first (0..=32) so longer prefixes
        // overwrite covered slots of shorter prefixes (leaf-push LPM).
        let mut buckets: [Vec<(u32, u16)>; 33] = std::array::from_fn(|_| Vec::new());
        for &(addr, plen, val) in entries {
            if plen <= 32 && val != COUNTRY_UNKNOWN {
                let masked = mask_v4(addr, plen);
                buckets[plen as usize].push((masked, val));
            }
        }
        if buckets.iter().all(Vec::is_empty) {
            return Ok(None);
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
                    let ply_idx = ensure_child_u32(&mut root[(prefix >> 16) as usize], &mut plies)?;
                    let span = 1usize << (24 - plen);
                    let base = ((prefix >> 8) & 0xff) as usize;
                    plies[ply_idx][base..base + span].fill(leaf);
                } else {
                    let ply1 = ensure_child_u32(&mut root[(prefix >> 16) as usize], &mut plies)?;
                    let mut slot = plies[ply1][((prefix >> 8) & 0xff) as usize];
                    let ply2 = ensure_child_u32(&mut slot, &mut plies)?;
                    plies[ply1][((prefix >> 8) & 0xff) as usize] = slot;
                    let span = 1usize << (32 - plen);
                    let base = (prefix & 0xff) as usize;
                    plies[ply2][base..base + span].fill(leaf);
                }
            }
        }

        let root_arr: Box<[u32; 65536]> = root.try_into().expect("root len is 65536");
        Ok(Some(Self {
            root: root_arr,
            plies: plies.into_boxed_slice(),
        }))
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

/// 16-8-...-8 multibit trie storing `u16` country codes for IPv6.
#[derive(Debug)]
struct CountryTrieV6 {
    root: Box<[u32; 65536]>,
    plies: Box<[[u32; 256]]>,
}

impl CountryTrieV6 {
    fn try_build(entries: &[([u8; 16], u8, u16)]) -> Result<Option<Self>, String> {
        if entries.is_empty() {
            return Ok(None);
        }
        let mut buckets: Vec<Vec<([u8; 16], u16)>> = (0..=128).map(|_| Vec::new()).collect();
        for &(addr, plen, val) in entries {
            if plen <= 128 && val != COUNTRY_UNKNOWN {
                let masked = mask_v6(addr, plen);
                buckets[plen as usize].push((masked, val));
            }
        }
        if buckets.iter().all(Vec::is_empty) {
            return Ok(None);
        }

        let mut root = vec![0u32; 65536].into_boxed_slice();
        let mut plies: Vec<[u32; 256]> = Vec::new();

        for (plen, bucket) in buckets.iter().enumerate() {
            let plen = plen as u8;
            for &(prefix, val) in bucket {
                let leaf = u32::from(val) << 1;
                let root_idx = (usize::from(prefix[0]) << 8) | usize::from(prefix[1]);
                if plen <= 16 {
                    let span = 1usize << (16 - plen);
                    root[root_idx..root_idx + span].fill(leaf);
                    continue;
                }
                let mut ply_idx = ensure_child_u32(&mut root[root_idx], &mut plies)?;
                let mut lvl = 2usize;
                while ((lvl + 1) * 8) < plen as usize {
                    let b = usize::from(prefix[lvl]);
                    let mut slot = plies[ply_idx][b];
                    let next_ply = ensure_child_u32(&mut slot, &mut plies)?;
                    plies[ply_idx][b] = slot;
                    ply_idx = next_ply;
                    lvl += 1;
                }
                let span = 1usize << (((lvl + 1) * 8) - plen as usize);
                let base = usize::from(prefix[lvl]);
                plies[ply_idx][base..base + span].fill(leaf);
            }
        }

        let root_arr: Box<[u32; 65536]> = root.try_into().expect("root len is 65536");
        Ok(Some(Self {
            root: root_arr,
            plies: plies.into_boxed_slice(),
        }))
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

/// 16-8-8 multibit trie storing full 32-bit ASNs in `u64` slots.
#[derive(Debug)]
struct AsnTrieV4 {
    root: Box<[u64; 65536]>,
    plies: Box<[[u64; 256]]>,
}

impl AsnTrieV4 {
    fn build(entries: &[(u32, u8, u32)]) -> Option<Self> {
        if entries.is_empty() {
            return None;
        }
        let mut buckets: [Vec<(u32, u32)>; 33] = std::array::from_fn(|_| Vec::new());
        for &(addr, plen, val) in entries {
            if plen <= 32 && val != ASN_UNKNOWN {
                let masked = mask_v4(addr, plen);
                buckets[plen as usize].push((masked, val));
            }
        }
        if buckets.iter().all(Vec::is_empty) {
            return None;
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
                    let ply_idx = ensure_child_u64(&mut root[(prefix >> 16) as usize], &mut plies);
                    let span = 1usize << (24 - plen);
                    let base = ((prefix >> 8) & 0xff) as usize;
                    plies[ply_idx][base..base + span].fill(leaf);
                } else {
                    let ply1 = ensure_child_u64(&mut root[(prefix >> 16) as usize], &mut plies);
                    let mut slot = plies[ply1][((prefix >> 8) & 0xff) as usize];
                    let ply2 = ensure_child_u64(&mut slot, &mut plies);
                    plies[ply1][((prefix >> 8) & 0xff) as usize] = slot;
                    let span = 1usize << (32 - plen);
                    let base = (prefix & 0xff) as usize;
                    plies[ply2][base..base + span].fill(leaf);
                }
            }
        }

        let root_arr: Box<[u64; 65536]> = root.try_into().expect("root len is 65536");
        Some(Self {
            root: root_arr,
            plies: plies.into_boxed_slice(),
        })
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

/// 16-8-...-8 multibit trie storing full 32-bit ASNs for IPv6.
#[derive(Debug)]
struct AsnTrieV6 {
    root: Box<[u64; 65536]>,
    plies: Box<[[u64; 256]]>,
}

impl AsnTrieV6 {
    fn build(entries: &[([u8; 16], u8, u32)]) -> Option<Self> {
        if entries.is_empty() {
            return None;
        }
        let mut buckets: Vec<Vec<([u8; 16], u32)>> = (0..=128).map(|_| Vec::new()).collect();
        for &(addr, plen, val) in entries {
            if plen <= 128 && val != ASN_UNKNOWN {
                let masked = mask_v6(addr, plen);
                buckets[plen as usize].push((masked, val));
            }
        }
        if buckets.iter().all(Vec::is_empty) {
            return None;
        }

        let mut root = vec![0u64; 65536].into_boxed_slice();
        let mut plies: Vec<[u64; 256]> = Vec::new();

        for (plen, bucket) in buckets.iter().enumerate() {
            let plen = plen as u8;
            for &(prefix, val) in bucket {
                let leaf = u64::from(val) << 1;
                let root_idx = (usize::from(prefix[0]) << 8) | usize::from(prefix[1]);
                if plen <= 16 {
                    let span = 1usize << (16 - plen);
                    root[root_idx..root_idx + span].fill(leaf);
                    continue;
                }
                let mut ply_idx = ensure_child_u64(&mut root[root_idx], &mut plies);
                let mut lvl = 2usize;
                while ((lvl + 1) * 8) < plen as usize {
                    let b = usize::from(prefix[lvl]);
                    let mut slot = plies[ply_idx][b];
                    let next_ply = ensure_child_u64(&mut slot, &mut plies);
                    plies[ply_idx][b] = slot;
                    ply_idx = next_ply;
                    lvl += 1;
                }
                let span = 1usize << (((lvl + 1) * 8) - plen as usize);
                let base = usize::from(prefix[lvl]);
                plies[ply_idx][base..base + span].fill(leaf);
            }
        }

        let root_arr: Box<[u64; 65536]> = root.try_into().expect("root len is 65536");
        Some(Self {
            root: root_arr,
            plies: plies.into_boxed_slice(),
        })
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

#[inline]
fn ensure_child_u32(slot: &mut u32, plies: &mut Vec<[u32; 256]>) -> Result<usize, String> {
    let cur = *slot;
    if cur & 1 == 1 {
        return Ok((cur >> 1) as usize);
    }
    let idx = plies.len();
    if idx >= (1usize << 31) {
        return Err(format!(
            "geoip country trie ply count overflow ({idx} >= 2^31)"
        ));
    }
    plies.push([cur; 256]);
    *slot = ((idx as u32) << 1) | 1;
    Ok(idx)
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

#[inline]
fn mask_v4(addr: u32, plen: u8) -> u32 {
    if plen == 0 {
        0
    } else if plen >= 32 {
        addr
    } else {
        addr & (!0u32 << (32 - plen))
    }
}

#[inline]
fn mask_v6(mut addr: [u8; 16], plen: u8) -> [u8; 16] {
    if plen >= 128 {
        return addr;
    }
    let full_bytes = (plen / 8) as usize;
    let rem_bits = plen % 8;
    if rem_bits != 0 {
        addr[full_bytes] &= !0u8 << (8 - rem_bits);
        for b in &mut addr[full_bytes + 1..] {
            *b = 0;
        }
    } else {
        for b in &mut addr[full_bytes..] {
            *b = 0;
        }
    }
    addr
}

/// Extract an embedded IPv4 address from IPv6 transition ranges that MaxMind
/// MMDB files alias onto the IPv4 search-tree subtree:
/// - `2002::/16` (6to4): bytes 2..6
/// - `2001::/32` (Teredo): bytes 4..8
/// - `::ffff:0:0/96` (IPv4-mapped): bytes 12..16
/// - `::/96` (IPv4-compatible, non-zero): bytes 12..16
#[inline(always)]
fn transition_v4(a: &[u8; 16]) -> Option<u32> {
    if a[0] == 0x20 && a[1] == 0x02 {
        return Some(u32::from_be_bytes([a[2], a[3], a[4], a[5]]));
    }
    if a[0] == 0x20 && a[1] == 0x01 && a[2] == 0 && a[3] == 0 {
        return Some(u32::from_be_bytes([a[4], a[5], a[6], a[7]]));
    }
    if a[0] | a[1] | a[2] | a[3] | a[4] | a[5] | a[6] | a[7] | a[8] | a[9] == 0 {
        if a[10] == 0xff && a[11] == 0xff {
            return Some(u32::from_be_bytes([a[12], a[13], a[14], a[15]]));
        }
        if a[10] == 0 && a[11] == 0 && (a[12] | a[13] | a[14] | a[15]) != 0 {
            return Some(u32::from_be_bytes([a[12], a[13], a[14], a[15]]));
        }
    }
    None
}

/// Immutable compiled GeoIP snapshot for both IPv4 and IPv6.
/// Empty by default (zero heap allocations when no GeoIP DB is loaded).
#[derive(Debug, Default)]
pub(crate) struct GeoTable {
    country_v4: Option<CountryTrieV4>,
    country_v6: Option<CountryTrieV6>,
    asn_v4: Option<AsnTrieV4>,
    asn_v6: Option<AsnTrieV6>,
    #[cfg(test)]
    generation: u64,
    #[cfg(test)]
    nets_country_v4: usize,
    #[cfg(test)]
    nets_country_v6: usize,
    #[cfg(test)]
    nets_asn_v4: usize,
    #[cfg(test)]
    nets_asn_v6: usize,
}

impl GeoTable {
    /// Empty table (no country or ASN database loaded). Zero heap allocations.
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// Build an immutable `GeoTable` from parsed prefix lists.
    pub(crate) fn try_build(
        _generation: u64,
        country_v4: &[(u32, u8, u16)],
        country_v6: &[([u8; 16], u8, u16)],
        asn_v4: &[(u32, u8, u32)],
        asn_v6: &[([u8; 16], u8, u32)],
    ) -> Result<Self, String> {
        Ok(Self {
            country_v4: CountryTrieV4::try_build(country_v4)?,
            country_v6: CountryTrieV6::try_build(country_v6)?,
            asn_v4: AsnTrieV4::build(asn_v4),
            asn_v6: AsnTrieV6::build(asn_v6),
            #[cfg(test)]
            generation: _generation,
            #[cfg(test)]
            nets_country_v4: country_v4.len(),
            #[cfg(test)]
            nets_country_v6: country_v6.len(),
            #[cfg(test)]
            nets_asn_v4: asn_v4.len(),
            #[cfg(test)]
            nets_asn_v6: asn_v6.len(),
        })
    }

    #[cfg(test)]
    pub(crate) fn build(
        generation: u64,
        country_v4: &[(u32, u8, u16)],
        country_v6: &[([u8; 16], u8, u16)],
        asn_v4: &[(u32, u8, u32)],
        asn_v6: &[([u8; 16], u8, u32)],
    ) -> Self {
        Self::try_build(generation, country_v4, country_v6, asn_v4, asn_v6)
            .expect("valid test geoip trie")
    }

    /// Compile an immutable `GeoTable` from a wire `GeoIPTableSnapshot`.
    /// Fails closed on any malformed prefix, country code, or zero ASN rather
    /// than silently dropping entries.
    pub(crate) fn try_from_snapshot(
        snap: &crate::protocol::GeoIPTableSnapshot,
    ) -> Result<Self, String> {
        let mut c4 = Vec::with_capacity(snap.country_v4.len());
        for entry in &snap.country_v4 {
            let net = entry
                .prefix
                .parse::<ipnet::Ipv4Net>()
                .map_err(|e| format!("geoip country_v4 invalid prefix {:?}: {e}", entry.prefix))?;
            let cc = pack_country_code(&entry.country)
                .ok_or_else(|| format!("geoip country_v4 invalid country {:?}", entry.country))?;
            c4.push((u32::from(net.network()), net.prefix_len(), cc));
        }
        let mut c6 = Vec::with_capacity(snap.country_v6.len());
        for entry in &snap.country_v6 {
            let net = entry
                .prefix
                .parse::<ipnet::Ipv6Net>()
                .map_err(|e| format!("geoip country_v6 invalid prefix {:?}: {e}", entry.prefix))?;
            let cc = pack_country_code(&entry.country)
                .ok_or_else(|| format!("geoip country_v6 invalid country {:?}", entry.country))?;
            c6.push((net.network().octets(), net.prefix_len(), cc));
        }
        let mut a4 = Vec::with_capacity(snap.asn_v4.len());
        for entry in &snap.asn_v4 {
            if entry.asn == 0 {
                return Err(format!(
                    "geoip asn_v4 prefix {:?} has zero ASN",
                    entry.prefix
                ));
            }
            let net = entry
                .prefix
                .parse::<ipnet::Ipv4Net>()
                .map_err(|e| format!("geoip asn_v4 invalid prefix {:?}: {e}", entry.prefix))?;
            a4.push((u32::from(net.network()), net.prefix_len(), entry.asn));
        }
        let mut a6 = Vec::with_capacity(snap.asn_v6.len());
        for entry in &snap.asn_v6 {
            if entry.asn == 0 {
                return Err(format!(
                    "geoip asn_v6 prefix {:?} has zero ASN",
                    entry.prefix
                ));
            }
            let net = entry
                .prefix
                .parse::<ipnet::Ipv6Net>()
                .map_err(|e| format!("geoip asn_v6 invalid prefix {:?}: {e}", entry.prefix))?;
            a6.push((net.network().octets(), net.prefix_len(), entry.asn));
        }
        Self::try_build(snap.generation, &c4, &c6, &a4, &a6)
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn has_country(&self) -> bool {
        self.country_v4.is_some() || self.country_v6.is_some()
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn has_asn(&self) -> bool {
        self.asn_v4.is_some() || self.asn_v6.is_some()
    }

    #[inline(always)]
    pub(crate) fn has_country_v4(&self) -> bool {
        self.country_v4.is_some()
    }

    #[inline(always)]
    pub(crate) fn has_country_v6(&self, addr: Ipv6Addr) -> bool {
        self.country_v6.is_some()
            || (transition_v4(&addr.octets()).is_some() && self.country_v4.is_some())
    }

    #[inline(always)]
    pub(crate) fn has_country_for(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.has_country_v4(),
            IpAddr::V6(v6) => self.has_country_v6(v6),
        }
    }

    #[inline(always)]
    pub(crate) fn has_asn_v4(&self) -> bool {
        self.asn_v4.is_some()
    }

    #[inline(always)]
    pub(crate) fn has_asn_v6(&self, addr: Ipv6Addr) -> bool {
        self.asn_v6.is_some()
            || (transition_v4(&addr.octets()).is_some() && self.asn_v4.is_some())
    }

    #[inline(always)]
    pub(crate) fn has_asn_for(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.has_asn_v4(),
            IpAddr::V6(v6) => self.has_asn_v6(v6),
        }
    }

    #[inline(always)]
    pub(crate) fn country_v4(&self, addr: Ipv4Addr) -> u16 {
        match self.country_v4.as_ref() {
            Some(t) => t.lookup(u32::from(addr)),
            None => COUNTRY_UNKNOWN,
        }
    }

    #[inline(always)]
    pub(crate) fn country_v6(&self, addr: Ipv6Addr) -> u16 {
        let octets = addr.octets();
        // Consult explicit IPv6 prefixes first so ::/0 or specific v6 ranges are
        // never shadowed; fall back to IPv4 transition ranges only on a v6 miss.
        if let Some(t) = self.country_v6.as_ref() {
            let cc = t.lookup(&octets);
            if cc != COUNTRY_UNKNOWN {
                return cc;
            }
        }
        if let Some(v4) = transition_v4(&octets) {
            if let Some(t) = self.country_v4.as_ref() {
                return t.lookup(v4);
            }
        }
        COUNTRY_UNKNOWN
    }

    #[inline(always)]
    pub(crate) fn country(&self, ip: IpAddr) -> u16 {
        match ip {
            IpAddr::V4(v4) => self.country_v4(v4),
            IpAddr::V6(v6) => self.country_v6(v6),
        }
    }

    #[inline(always)]
    pub(crate) fn asn_v4(&self, addr: Ipv4Addr) -> u32 {
        match self.asn_v4.as_ref() {
            Some(t) => t.lookup(u32::from(addr)),
            None => ASN_UNKNOWN,
        }
    }

    #[inline(always)]
    pub(crate) fn asn_v6(&self, addr: Ipv6Addr) -> u32 {
        let octets = addr.octets();
        if let Some(t) = self.asn_v6.as_ref() {
            let asn = t.lookup(&octets);
            if asn != ASN_UNKNOWN {
                return asn;
            }
        }
        if let Some(v4) = transition_v4(&octets) {
            if let Some(t) = self.asn_v4.as_ref() {
                return t.lookup(v4);
            }
        }
        ASN_UNKNOWN
    }

    #[inline(always)]
    pub(crate) fn asn(&self, ip: IpAddr) -> u32 {
        match ip {
            IpAddr::V4(v4) => self.asn_v4(v4),
            IpAddr::V6(v6) => self.asn_v6(v6),
        }
    }

    #[cfg(test)]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    #[cfg(test)]
    pub(crate) fn counts(&self) -> (usize, usize, usize, usize) {
        (
            self.nets_country_v4,
            self.nets_country_v6,
            self.nets_asn_v4,
            self.nets_asn_v6,
        )
    }
}

/// Shared, wait-free atomic handle to the active [`GeoTable`].
///
/// Cloning the handle clones only the outer `Arc`, so every `PolicyState` and
/// `Filter` sharing a handle immediately observes atomic [`swap`](Self::swap)
/// updates without rebuilding forwarding tables or resetting sessions.
#[derive(Clone, Debug)]
pub(crate) struct GeoTableHandle(Arc<ArcSwap<GeoTable>>);

impl Default for GeoTableHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoTableHandle {
    pub(crate) fn new() -> Self {
        Self(Arc::new(ArcSwap::from_pointee(GeoTable::empty())))
    }

    /// Atomically replace the active [`GeoTable`]. Readers observe either the
    /// complete old table or the complete new table, never a partial state.
    pub(crate) fn swap(&self, table: Arc<GeoTable>) {
        self.0.store(table);
    }

    /// Wait-free, lock-free, zero-allocation guard load of the active table.
    #[inline(always)]
    pub(crate) fn load(&self) -> Guard<Arc<GeoTable>> {
        self.0.load()
    }
}

/// Action-aware country constraint evaluation (#20047):
/// - If `!constrained`, returns `true`.
/// - If `set.is_empty()` while constrained (orphan excluded flag), returns `false`.
/// - If `!has_db` (country database not loaded for this address family):
///   returns `fail_closed_match` (`true` for deny/reject/discard so a geo blocklist
///   cannot fail open to a later permit; `false` for permit/accept so a geo allowlist
///   cannot admit without data).
/// - If `cc == COUNTRY_UNKNOWN` (database loaded, address unmapped such as RFC1918):
///   returns `fail_closed_match && excluded` (unmapped addresses do not match permit
///   rules or positive deny rules, but do match negated `deny *-except` rules).
/// - Otherwise returns `set.contains(&cc) ^ excluded`.
#[inline(always)]
pub(crate) fn country_constraint_matches_for_action(
    has_db: bool,
    constrained: bool,
    excluded: bool,
    set: &[u16],
    cc: u16,
    fail_closed_match: bool,
) -> bool {
    if !constrained {
        return true;
    }
    if set.is_empty() {
        return false;
    }
    if !has_db {
        return fail_closed_match;
    }
    if cc == COUNTRY_UNKNOWN {
        return fail_closed_match && excluded;
    }
    set.contains(&cc) ^ excluded
}

/// Evaluate a country constraint against a loaded `GeoTable` (permit/conservative
/// no-match polarity).
#[cfg(test)]
#[inline(always)]
pub(crate) fn country_constraint_matches(
    geo: &GeoTable,
    constrained: bool,
    excluded: bool,
    set: &[u16],
    cc: u16,
) -> bool {
    country_constraint_matches_for_action(geo.has_country(), constrained, excluded, set, cc, false)
}

/// Action-aware ASN constraint evaluation (#20047).
/// Mirrors [`country_constraint_matches_for_action`].
#[inline(always)]
pub(crate) fn asn_constraint_matches_for_action(
    has_db: bool,
    constrained: bool,
    excluded: bool,
    set: &[u32],
    asn: u32,
    fail_closed_match: bool,
) -> bool {
    if !constrained {
        return true;
    }
    if set.is_empty() {
        return false;
    }
    if !has_db {
        return fail_closed_match;
    }
    if asn == ASN_UNKNOWN {
        return fail_closed_match && excluded;
    }
    set.contains(&asn) ^ excluded
}

/// Evaluate an ASN constraint against a loaded `GeoTable` (permit/conservative
/// no-match polarity).
#[cfg(test)]
#[inline(always)]
pub(crate) fn asn_constraint_matches(
    geo: &GeoTable,
    constrained: bool,
    excluded: bool,
    set: &[u32],
    asn: u32,
) -> bool {
    asn_constraint_matches_for_action(geo.has_asn(), constrained, excluded, set, asn, false)
}
