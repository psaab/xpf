//! Per-destination BGP/BMP eligibility multibit trie (16-8-8 IPv4, 16-8-...-8 IPv6).
//!
//! Each bound target (a BGP peer address) gets one bit in a 31-bit mask
//! (`ELIG_MAX_TARGETS = 31`). Trie slots encode:
//! - even (`slot & 1 == 0`): leaf target mask `slot >> 1`
//! - odd  (`slot & 1 == 1`): child ply index `slot >> 1`
//!
//! Immutable after `EligBuilder::build()` and swapped via `ArcSwap` so hot-path
//! lookups perform zero locking and zero allocations.
//!
//! Memory layout (#19579):
//! - Unused address families hold `None` (avoiding 256 KiB root allocations for
//!   empty IPv4 or IPv6 tables).
//! - Child plies live in one flat contiguous `Box<[EligPly]>` slice (eliminating
//!   per-ply heap indirection).

use ipnet::IpNet;
#[cfg(test)]
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Maximum distinct bound targets per routing table (31 bits alongside 1-bit ply tag).
pub(crate) const ELIG_MAX_TARGETS: usize = 31;
pub(crate) const ELIG_MASK_ALL: u32 = (1u32 << ELIG_MAX_TARGETS) - 1;

/// Freshness lifecycle state of a routing table's eligibility view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum EligState {
    #[default]
    Off,
    Pending,
    Fresh,
    Stale,
    Expired,
}

impl EligState {
    pub(crate) fn from_wire(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "fresh" => Self::Fresh,
            "stale" => Self::Stale,
            "expired" => Self::Expired,
            _ => Self::Off,
        }
    }
}

/// Aggregate table coverage for a bound target bit.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EligCoverage {
    Unbound,
    All,
    Partial,
    None,
}

/// Per-destination eligibility explanation for one member.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EligReason {
    NotGated,
    HasPath,
    NoData,
    NoPath,
    Expired,
}

#[cfg(test)]
impl EligReason {
    #[inline]
    pub(crate) fn is_eligible(self) -> bool {
        matches!(self, Self::NotGated | Self::HasPath)
    }
}

#[derive(Debug, Clone, Copy)]
struct EligPly {
    leaves: [u32; 256],
}

impl EligPly {
    #[inline]
    fn filled(val: u32) -> Self {
        Self { leaves: [val; 256] }
    }
}

#[derive(Debug)]
struct EligTrieBuilder {
    root: Box<[u32; 65536]>,
    plies: Vec<EligPly>,
}

impl EligTrieBuilder {
    fn new() -> Self {
        Self {
            root: vec![0u32; 65536].into_boxed_slice().try_into().unwrap(),
            plies: Vec::new(),
        }
    }

    #[inline]
    fn lookup4(&self, dst: u32) -> u32 {
        let mut l = self.root[(dst >> 16) as usize];
        if l & 1 == 0 {
            return l >> 1;
        }
        l = self.plies[(l >> 1) as usize].leaves[((dst >> 8) & 0xff) as usize];
        if l & 1 == 0 {
            return l >> 1;
        }
        self.plies[(l >> 1) as usize].leaves[(dst & 0xff) as usize] >> 1
    }

    #[inline]
    fn lookup6(&self, dst: [u8; 16]) -> u32 {
        let idx = ((dst[0] as usize) << 8) | (dst[1] as usize);
        let mut l = self.root[idx];
        let mut lvl = 2usize;
        while (l & 1) == 1 && lvl < 16 {
            l = self.plies[(l >> 1) as usize].leaves[dst[lvl] as usize];
            lvl += 1;
        }
        l >> 1
    }

    fn ensure_child_ply_root(&mut self, root_idx: usize) -> usize {
        let l = self.root[root_idx];
        if l & 1 == 1 {
            return (l >> 1) as usize;
        }
        let new_idx = self.plies.len();
        self.plies.push(EligPly::filled(l));
        self.root[root_idx] = ((new_idx as u32) << 1) | 1;
        new_idx
    }

    fn ensure_child_ply_nested(&mut self, parent_ply: usize, slot_idx: usize) -> usize {
        let l = self.plies[parent_ply].leaves[slot_idx];
        if l & 1 == 1 {
            return (l >> 1) as usize;
        }
        let new_idx = self.plies.len();
        self.plies.push(EligPly::filled(l));
        self.plies[parent_ply].leaves[slot_idx] = ((new_idx as u32) << 1) | 1;
        new_idx
    }

    fn insert4(&mut self, prefix: u32, plen: u8, val: u32) {
        let leaf = (val & ELIG_MASK_ALL) << 1;
        if plen <= 16 {
            let span = 1usize << (16 - plen);
            let base = (prefix >> 16) as usize;
            for i in 0..span {
                self.root[base + i] = leaf;
            }
        } else if plen <= 24 {
            let ply = self.ensure_child_ply_root((prefix >> 16) as usize);
            let span = 1usize << (24 - plen);
            let base = ((prefix >> 8) & 0xff) as usize;
            let leaves = &mut self.plies[ply].leaves;
            for i in 0..span {
                leaves[base + i] = leaf;
            }
        } else {
            let ply1 = self.ensure_child_ply_root((prefix >> 16) as usize);
            let ply2 = self.ensure_child_ply_nested(ply1, ((prefix >> 8) & 0xff) as usize);
            let span = 1usize << (32 - plen);
            let base = (prefix & 0xff) as usize;
            let leaves = &mut self.plies[ply2].leaves;
            for i in 0..span {
                leaves[base + i] = leaf;
            }
        }
    }

    fn insert6(&mut self, prefix: [u8; 16], plen: u8, val: u32) {
        let leaf = (val & ELIG_MASK_ALL) << 1;
        if plen <= 16 {
            let span = 1usize << (16 - plen);
            let base = ((prefix[0] as usize) << 8) | (prefix[1] as usize);
            for i in 0..span {
                self.root[base + i] = leaf;
            }
            return;
        }
        let root_idx = ((prefix[0] as usize) << 8) | (prefix[1] as usize);
        let mut ply = self.ensure_child_ply_root(root_idx);
        let mut lvl = 2usize;
        while ((lvl + 1) * 8) < (plen as usize) {
            ply = self.ensure_child_ply_nested(ply, prefix[lvl] as usize);
            lvl += 1;
        }
        let span = 1usize << (((lvl + 1) * 8) - (plen as usize));
        let base = prefix[lvl] as usize;
        let leaves = &mut self.plies[ply].leaves;
        for i in 0..span {
            leaves[base + i] = leaf;
        }
    }

    fn finish(self) -> EligTrie {
        EligTrie {
            root: self.root,
            plies: self.plies.into_boxed_slice(),
        }
    }
}

#[derive(Debug)]
struct EligTrie {
    root: Box<[u32; 65536]>,
    plies: Box<[EligPly]>,
}

impl EligTrie {
    #[inline]
    fn lookup4(&self, dst: u32) -> u32 {
        let mut l = self.root[(dst >> 16) as usize];
        if l & 1 == 0 {
            return l >> 1;
        }
        l = self.plies[(l >> 1) as usize].leaves[((dst >> 8) & 0xff) as usize];
        if l & 1 == 0 {
            return l >> 1;
        }
        self.plies[(l >> 1) as usize].leaves[(dst & 0xff) as usize] >> 1
    }

    #[inline]
    fn lookup6(&self, dst: [u8; 16]) -> u32 {
        let idx = ((dst[0] as usize) << 8) | (dst[1] as usize);
        let mut l = self.root[idx];
        let mut lvl = 2usize;
        while (l & 1) == 1 && lvl < 16 {
            l = self.plies[(l >> 1) as usize].leaves[dst[lvl] as usize];
            lvl += 1;
        }
        l >> 1
    }
}

/// Immutable compiled eligibility table for one routing table (both IPv4 & IPv6).
#[derive(Debug)]
pub(crate) struct EligTable {
    v4: Option<EligTrie>,
    v6: Option<EligTrie>,
    pub(crate) all_mask4: u32,
    pub(crate) all_mask6: u32,
    #[cfg(test)]
    pub(crate) any_mask4: u32,
    #[cfg(test)]
    pub(crate) any_mask6: u32,
    #[cfg(test)]
    pub(crate) nets4: usize,
    #[cfg(test)]
    pub(crate) nets6: usize,
    #[cfg(test)]
    pub(crate) pruned: usize,
}

impl EligTable {
    #[inline]
    pub(crate) fn lookup4(&self, dst: u32) -> u32 {
        match &self.v4 {
            Some(t) => t.lookup4(dst),
            None => 0,
        }
    }

    #[inline]
    pub(crate) fn lookup6(&self, dst: [u8; 16]) -> u32 {
        match &self.v6 {
            Some(t) => t.lookup6(dst),
            None => 0,
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn lookup_ip(&self, dst: IpAddr) -> u32 {
        match dst {
            IpAddr::V4(v4) => self.lookup4(u32::from(v4)),
            IpAddr::V6(v6) => self.lookup6(v6.octets()),
        }
    }

    #[cfg(test)]
    pub(crate) fn coverage_of(&self, bit: u32, v6: bool) -> EligCoverage {
        if bit == 0 {
            return EligCoverage::Unbound;
        }
        let (all, any) = if v6 {
            (self.all_mask6, self.any_mask6)
        } else {
            (self.all_mask4, self.any_mask4)
        };
        if all & bit != 0 {
            EligCoverage::All
        } else if any & bit != 0 {
            EligCoverage::Partial
        } else {
            EligCoverage::None
        }
    }
}

#[derive(Clone, Copy)]
struct EligEntry {
    prefix: IpNet,
    mask: u32,
}

/// Builder that sorts entries shortest-prefix-first, ORs covering ancestor masks
/// into more-specific prefixes, prunes redundant prefixes, and computes
/// `all_mask` / `any_mask` fast-path summaries.
pub(crate) struct EligBuilder {
    entries: Vec<EligEntry>,
    has_default4: bool,
    has_default6: bool,
}

impl EligBuilder {
    pub(crate) fn with_capacity(hint: usize) -> Self {
        Self {
            entries: Vec::with_capacity(hint),
            has_default4: false,
            has_default6: false,
        }
    }

    pub(crate) fn add(&mut self, prefix: IpNet, mask: u32) {
        let masked = prefix.trunc();
        let mask = mask & ELIG_MASK_ALL;
        // Zero-mask entries carry no reachable peers; ignoring them prevents a
        // zero-mask /0 from setting has_default and bypassing the trie.
        if mask == 0 {
            return;
        }
        match masked {
            IpNet::V4(n) if n.prefix_len() == 0 => self.has_default4 = true,
            IpNet::V6(n) if n.prefix_len() == 0 => self.has_default6 = true,
            _ => {}
        }
        self.entries.push(EligEntry {
            prefix: masked,
            mask,
        });
    }

    #[cfg(test)]
    pub(crate) fn add_v4(&mut self, net: Ipv4Net, mask: u32) {
        self.add(IpNet::V4(net), mask);
    }

    #[cfg(test)]
    pub(crate) fn add_v6(&mut self, net: Ipv6Net, mask: u32) {
        self.add(IpNet::V6(net), mask);
    }

    pub(crate) fn build(self) -> EligTable {
        // Counting sort by prefix_len (0..=128) for O(N) shortest-first ordering.
        let mut counts = [0usize; 130];
        for e in &self.entries {
            counts[e.prefix.prefix_len() as usize + 1] += 1;
        }
        for i in 1..counts.len() {
            counts[i] += counts[i - 1];
        }
        let mut sorted = vec![
            EligEntry {
                prefix: IpNet::V4(ipnet::Ipv4Net::default()),
                mask: 0,
            };
            self.entries.len()
        ];
        for e in self.entries {
            let b = e.prefix.prefix_len() as usize;
            sorted[counts[b]] = e;
            counts[b] += 1;
        }

        let mut v4: Option<EligTrieBuilder> = None;
        let mut v6: Option<EligTrieBuilder> = None;
        let mut all4 = ELIG_MASK_ALL;
        let mut all6 = ELIG_MASK_ALL;
        let mut any4 = 0u32;
        let mut any6 = 0u32;
        let mut nets4 = 0usize;
        let mut nets6 = 0usize;
        let mut pruned = 0usize;

        for e in sorted {
            match e.prefix {
                IpNet::V4(n) => {
                    let trie = v4.get_or_insert_with(EligTrieBuilder::new);
                    let addr = u32::from(n.network());
                    // OR covering ancestor reachability so a peer announcing an
                    // aggregate/default remains eligible when another peer
                    // announces a more-specific prefix.
                    let cur = trie.lookup4(addr);
                    let eff = (cur | e.mask) & ELIG_MASK_ALL;
                    if cur == eff {
                        pruned += 1;
                        continue;
                    }
                    trie.insert4(addr, n.prefix_len(), eff);
                    nets4 += 1;
                    all4 &= eff;
                    any4 |= eff;
                }
                IpNet::V6(n) => {
                    let trie = v6.get_or_insert_with(EligTrieBuilder::new);
                    let octs = n.network().octets();
                    let cur = trie.lookup6(octs);
                    let eff = (cur | e.mask) & ELIG_MASK_ALL;
                    if cur == eff {
                        pruned += 1;
                        continue;
                    }
                    trie.insert6(octs, n.prefix_len(), eff);
                    nets6 += 1;
                    all6 &= eff;
                    any6 |= eff;
                }
            }
        }

        if !self.has_default4 || nets4 == 0 {
            all4 = 0;
        }
        if !self.has_default6 || nets6 == 0 {
            all6 = 0;
        }

        let _ = (any4, any6, pruned);

        EligTable {
            v4: v4.map(EligTrieBuilder::finish),
            v6: v6.map(EligTrieBuilder::finish),
            all_mask4: all4 & ELIG_MASK_ALL,
            all_mask6: all6 & ELIG_MASK_ALL,
            #[cfg(test)]
            any_mask4: any4 & ELIG_MASK_ALL,
            #[cfg(test)]
            any_mask6: any6 & ELIG_MASK_ALL,
            #[cfg(test)]
            nets4,
            #[cfg(test)]
            nets6,
            #[cfg(test)]
            pruned,
        }
    }
}

/// One routing table's compiled eligibility view with inline `all_mask` bypass.
#[derive(Debug, Clone, Default)]
pub(crate) struct EligView {
    pub(crate) table: Option<Arc<EligTable>>,
    pub(crate) all4: u32,
    pub(crate) all6: u32,
    pub(crate) state: EligState,
}

impl EligView {
    pub(crate) fn new(table: Option<Arc<EligTable>>, state: EligState) -> Self {
        let (all4, all6) = match &table {
            Some(t) => (t.all_mask4, t.all_mask6),
            None => (0, 0),
        };
        Self {
            table,
            all4,
            all6,
            state,
        }
    }

    /// Single-lookup destination reachability mask for all 31 targets in one
    /// routing table.
    #[inline]
    pub(crate) fn lookup_mask(&self, dst: IpAddr) -> u32 {
        match &self.table {
            Some(t) => match dst {
                IpAddr::V4(v4) => t.lookup4(u32::from(v4)),
                IpAddr::V6(v6) => t.lookup6(v6.octets()),
            },
            None => 0,
        }
    }

    #[inline]
    pub(crate) fn eligible_for_v4(&self, bit: u32, dst: Ipv4Addr) -> bool {
        if bit == 0 {
            return true;
        }
        if self.all4 & bit != 0 {
            return true;
        }
        match &self.table {
            Some(t) => (t.lookup4(u32::from(dst)) & bit) != 0,
            None => false,
        }
    }

    #[inline]
    pub(crate) fn eligible_for_v6(&self, bit: u32, dst: Ipv6Addr) -> bool {
        if bit == 0 {
            return true;
        }
        if self.all6 & bit != 0 {
            return true;
        }
        match &self.table {
            Some(t) => (t.lookup6(dst.octets()) & bit) != 0,
            None => false,
        }
    }

    #[inline]
    pub(crate) fn eligible_for(&self, bit: u32, dst: IpAddr) -> bool {
        match dst {
            IpAddr::V4(v4) => self.eligible_for_v4(bit, v4),
            IpAddr::V6(v6) => self.eligible_for_v6(bit, v6),
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn explain_for(&self, bit: u32, dst: IpAddr) -> EligReason {
        if bit == 0 {
            return EligReason::NotGated;
        }
        if self.eligible_for(bit, dst) {
            return EligReason::HasPath;
        }
        match self.state {
            EligState::Off | EligState::Pending => EligReason::NoData,
            EligState::Expired => EligReason::Expired,
            EligState::Fresh | EligState::Stale => EligReason::NoPath,
        }
    }
}

/// Lock-free indexed store of per-table eligibility views (swapped via `ArcSwap`).
#[derive(Debug, Clone, Default)]
pub(crate) struct EligTableStore {
    views: Vec<EligView>,
}

static EMPTY_ELIG_VIEW: EligView = EligView {
    table: None,
    all4: 0,
    all6: 0,
    state: EligState::Off,
};

impl EligTableStore {
    #[inline]
    pub(crate) fn view(&self, tab: u8) -> &EligView {
        self.views.get(tab as usize).unwrap_or(&EMPTY_ELIG_VIEW)
    }

    pub(crate) fn with_updated(&self, tab: u8, view: EligView) -> Self {
        let mut next = self.clone();
        let idx = tab as usize;
        if next.views.len() <= idx {
            next.views.resize_with(idx + 1, EligView::default);
        }
        next.views[idx] = view;
        next
    }
}
