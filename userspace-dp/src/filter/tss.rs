//! Tuple-Space Search (TSS) classifier for large stateless firewall filters (#19585).
//!
//! Linear evaluation in `engine/eval.rs` is O(N) per packet: fast for small filters
//! (<= 48 terms), but collapses on large DDoS / ACL filters with hundreds to thousands
//! of prefix + protocol + port terms.
//!
//! TSS compiles filters above [`DEFAULT_TSS_THRESHOLD`] terms into immutable,
//! open-addressed flat hash tables grouped by `(src_prefix_len, dst_prefix_len,
//! proto_mask, port_mask)` tuple shapes:
//!
//! - Shapes are sorted ascending by `min_priority` (lowest term index in that shape)
//!   so lookup terminates early once `best_matched_idx <= next_shape.min_priority`.
//! - Single-entry hash slots store their packed term index inline (zero extra indirection);
//!   multi-entry slots point `(off, cnt)` into a packed ascending `entries` slice.
//! - Terms whose match criteria are 100% captured by the tuple key carry `EXACT_KEY_BIT`
//!   and skip per-term re-verification on hash hit.
//! - Complex/range/except/wildcard-only terms land in a priority-ordered `fallback`
//!   slice interleaved with shape `min_priority` checks, guaranteeing 100% identical
//!   Junos first-match (and `continue_term` / `next term`) semantics with zero hot-path
//!   allocations.

use super::engine::matching::{AddrFamily, V4Family, V6Family, term_matches_family};
use super::{Filter, FilterTerm, PacketLengthMatcher, PortMatcher, TermMatchExtra};
use crate::prefix::{mask_v4, mask_v6};
use rustc_hash::FxHashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Default term-count threshold above which [`Filter`] compiles a [`TssClassifier`].
pub(crate) const DEFAULT_TSS_THRESHOLD: usize = 48;

const PORT_MASK_SRC: u8 = 0b01;
const PORT_MASK_DST: u8 = 0b10;

/// Top bit of a packed entry `u32` indicating that the tuple hash key fully
/// covers every match criterion on the term (no `term_matches_family` re-check needed).
const EXACT_KEY_BIT: u32 = 1u32 << 31;
const IDX_MASK: u32 = !EXACT_KEY_BIT;

const MAX_PREFIX_EXPAND: usize = 4;
const MAX_PROTO_EXPAND: usize = 2;
const MAX_CARTESIAN_EXPAND: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct ShapeKey {
    src_plen: u8,
    dst_plen: u8,
    has_proto: bool,
    port_mask: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct TssKey4 {
    src: u32,
    dst: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    _pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct TssSlot4 {
    key: TssKey4,
    /// When `cnt == 1`, holds the packed term entry directly (`idx | EXACT_KEY_BIT`).
    /// When `cnt > 1`, holds the starting offset into `TssShape4::entries`.
    off_or_entry: u32,
    /// 0 = empty slot, 1 = inline entry, >1 = slice length in `entries`.
    cnt: u32,
}

const _: () = assert!(std::mem::size_of::<TssKey4>() == 16);
const _: () = assert!(std::mem::size_of::<TssSlot4>() == 24);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct TssKey6 {
    src: u128,
    dst: u128,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    _pad: [u8; 3],
}

/// Cache-line-aligned IPv6 hash slot: one 64-byte line per probe.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default)]
struct TssSlot6 {
    key: TssKey6,
    off_or_entry: u32,
    cnt: u32,
}

const _: () = assert!(std::mem::align_of::<TssSlot6>() == 64);
const _: () = assert!(std::mem::size_of::<TssSlot6>() == 64);

#[derive(Debug)]
struct TssShape4 {
    min_priority: u32,
    max_priority: u32,
    src_mask: u32,
    dst_mask: u32,
    has_proto: bool,
    port_mask: u8,
    slot_mask: usize,
    slots: Box<[TssSlot4]>,
    entries: Box<[u32]>,
}

#[derive(Debug)]
struct TssShape6 {
    min_priority: u32,
    max_priority: u32,
    src_mask: u128,
    dst_mask: u128,
    has_proto: bool,
    port_mask: u8,
    slot_mask: usize,
    slots: Box<[TssSlot6]>,
    entries: Box<[u32]>,
}

#[derive(Debug)]
struct TssFamilyTable4 {
    shapes: Box<[TssShape4]>,
    fallback: Box<[u32]>,
}

#[derive(Debug)]
struct TssFamilyTable6 {
    shapes: Box<[TssShape6]>,
    fallback: Box<[u32]>,
}

/// Immutable compiled Tuple-Space Search classifier for a [`Filter`].
#[derive(Debug)]
pub(crate) struct TssClassifier {
    v4: Option<TssFamilyTable4>,
    v6: Option<TssFamilyTable6>,
}

impl TssClassifier {
    /// Compile a TSS classifier for `terms` in `family` (`"inet"`, `"inet6"`, or other/both).
    pub(crate) fn build(terms: &[FilterTerm], family: &str) -> Self {
        let v4 = (family != "inet6").then(|| build_table_v4(terms));
        let v6 = (family != "inet").then(|| build_table_v6(terms));
        Self { v4, v6 }
    }

    #[cfg(test)]
    pub(crate) fn shape_count_v4(&self) -> usize {
        self.v4.as_ref().map_or(0, |t| t.shapes.len())
    }

    #[cfg(test)]
    pub(crate) fn shape_count_v6(&self) -> usize {
        self.v6.as_ref().map_or(0, |t| t.shapes.len())
    }

    #[cfg(test)]
    pub(crate) fn fallback_count_v4(&self) -> usize {
        self.v4.as_ref().map_or(0, |t| t.fallback.len())
    }

    #[cfg(test)]
    pub(crate) fn fallback_count_v6(&self) -> usize {
        self.v6.as_ref().map_or(0, |t| t.fallback.len())
    }
}

/// Family-generic dispatch connecting [`AddrFamily`] to the compiled TSS tables.
pub(in crate::filter) trait TssFamily: AddrFamily {
    fn find_first_match_in_tss(
        tss: &TssClassifier,
        terms: &[FilterTerm],
        src_ip: Self::Addr,
        dst_ip: Self::Addr,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        dscp: u8,
        extra: TermMatchExtra<'_>,
        min_idx: usize,
    ) -> Result<Option<usize>, ()>;
}

impl TssFamily for V4Family {
    #[inline(always)]
    fn find_first_match_in_tss(
        tss: &TssClassifier,
        terms: &[FilterTerm],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        dscp: u8,
        extra: TermMatchExtra<'_>,
        min_idx: usize,
    ) -> Result<Option<usize>, ()> {
        let Some(table) = tss.v4.as_ref() else {
            return Err(());
        };
        Ok(table.find_first_match(
            terms, src_ip, dst_ip, protocol, src_port, dst_port, dscp, extra, min_idx,
        ))
    }
}

impl TssFamily for V6Family {
    #[inline(always)]
    fn find_first_match_in_tss(
        tss: &TssClassifier,
        terms: &[FilterTerm],
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        dscp: u8,
        extra: TermMatchExtra<'_>,
        min_idx: usize,
    ) -> Result<Option<usize>, ()> {
        let Some(table) = tss.v6.as_ref() else {
            return Err(());
        };
        Ok(table.find_first_match(
            terms, src_ip, dst_ip, protocol, src_port, dst_port, dscp, extra, min_idx,
        ))
    }
}

/// Find the lowest term index `idx >= start_idx` matching the packet, using
/// `filter.tss` when available for family `F` and falling back to linear scan
/// for small filters (<= 48 terms) or cross-family synthetic invocations.
#[inline(always)]
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature"
)]
pub(in crate::filter) fn find_next_matching_term<F: TssFamily>(
    filter: &Filter,
    src_ip: F::Addr,
    dst_ip: F::Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    start_idx: usize,
) -> Option<usize> {
    if start_idx >= filter.terms.len() {
        return None;
    }
    if let Some(tss) = filter.tss.as_deref() {
        if let Ok(found) = F::find_first_match_in_tss(
            tss,
            &filter.terms,
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port,
            dscp,
            extra,
            start_idx,
        ) {
            return found;
        }
    }
    for (offset, term) in filter.terms[start_idx..].iter().enumerate() {
        if term_matches_family::<F>(
            term, src_ip, dst_ip, protocol, src_port, dst_port, dscp, extra,
        ) {
            return Some(start_idx + offset);
        }
    }
    None
}

#[inline(always)]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline(always)]
fn hash4(k: &TssKey4) -> usize {
    let a = (u64::from(k.src)) | (u64::from(k.dst) << 32);
    let b = u64::from(k.src_port) | (u64::from(k.dst_port) << 16) | (u64::from(k.proto) << 32);
    mix64(a ^ b.wrapping_mul(0x9e37_79b9_7f4a_7c15)) as usize
}

#[inline(always)]
fn hash6(k: &TssKey6) -> usize {
    let s_lo = k.src as u64;
    let s_hi = (k.src >> 64) as u64;
    let d_lo = k.dst as u64;
    let d_hi = (k.dst >> 64) as u64;
    let meta = u64::from(k.src_port) | (u64::from(k.dst_port) << 16) | (u64::from(k.proto) << 32);
    let h1 = mix64(s_lo ^ s_hi.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let h2 = mix64(d_lo ^ d_hi.wrapping_mul(0x517c_c1b7_2722_0a95));
    mix64(h1 ^ h2.rotate_left(17) ^ meta.wrapping_mul(0x94d0_49bb_1331_11eb)) as usize
}

fn table_size(n_groups: usize) -> usize {
    let mut size = 8usize;
    let min_needed = n_groups.saturating_mul(2);
    while size < min_needed {
        size <<= 1;
    }
    size
}

fn term_is_statically_unsatisfiable_common(term: &FilterTerm) -> bool {
    if term.protocol_match_enabled && term.protocol_bitmap == [0; 4] {
        return true;
    }
    if term.source_port_constrained && matches!(term.source_ports, PortMatcher::Any) {
        return true;
    }
    if term.dest_port_constrained && matches!(term.dest_ports, PortMatcher::Any) {
        return true;
    }
    if term.packet_length_constrained && matches!(term.packet_lengths, PacketLengthMatcher::Any) {
        return true;
    }
    false
}

/// Extract protocol choices for TSS key expansion:
/// returns `(choices, exact_proto)` where `choices` is `SmallVec<[Option<u8>; 2]>`.
/// `None` entry means `has_proto = false` (wildcard).
fn extract_proto_choices(term: &FilterTerm) -> (smallvec::SmallVec<[Option<u8>; 2]>, bool) {
    let mut out = smallvec::SmallVec::new();
    if !term.protocol_match_enabled {
        out.push(None);
        return (out, true);
    }
    let mut count = 0usize;
    for (word_idx, &word) in term.protocol_bitmap.iter().enumerate() {
        let mut w = word;
        while w != 0 {
            let bit = w.trailing_zeros() as usize;
            w &= w - 1;
            count += 1;
            if count <= MAX_PROTO_EXPAND {
                out.push(Some((word_idx * 64 + bit) as u8));
            }
        }
    }
    if count > MAX_PROTO_EXPAND {
        out.clear();
        out.push(None);
        return (out, false);
    }
    (out, true)
}

fn extract_port_choice(
    constrained: bool,
    except: bool,
    matcher: &PortMatcher,
) -> (Option<u16>, bool) {
    if !constrained {
        return (None, true);
    }
    if !except {
        if let PortMatcher::Single(p) = matcher {
            return (Some(*p), true);
        }
    }
    (None, false)
}

fn term_has_extra_recheck(term: &FilterTerm) -> bool {
    // #19584: GeoIP country/ASN match terms are not captured by the TSS tuple
    // hash key, so they must never carry `EXACT_KEY_BIT` and must always run
    // `term_matches_family` with `extra.geo`.
    term.dscp_match_enabled || term.has_per_packet_l4_match() || term.geo.enabled
}

fn build_table_v4(terms: &[FilterTerm]) -> TssFamilyTable4 {
    let mut buckets: FxHashMap<ShapeKey, Vec<(TssKey4, u32)>> = FxHashMap::default();
    let mut fallback: Vec<u32> = Vec::new();

    for (term_idx, term) in terms.iter().enumerate() {
        if term_is_statically_unsatisfiable_common(term) {
            continue;
        }
        if term.source_addr_constrained && !term.source_except && term.source_v4.is_empty() {
            continue;
        }
        if term.dest_addr_constrained && !term.dest_except && term.dest_v4.is_empty() {
            continue;
        }

        let mut src_choices: smallvec::SmallVec<[(u8, u32); 4]> = smallvec::SmallVec::new();
        let mut exact_src = true;
        if !term.source_addr_constrained || (term.source_except && term.source_v4.is_empty()) {
            src_choices.push((0, 0));
        } else if !term.source_except && term.source_v4.len() <= MAX_PREFIX_EXPAND {
            for p in &term.source_v4 {
                src_choices.push((p.prefix_len(), p.network_u32()));
            }
        } else {
            src_choices.push((0, 0));
            exact_src = false;
        }

        let mut dst_choices: smallvec::SmallVec<[(u8, u32); 4]> = smallvec::SmallVec::new();
        let mut exact_dst = true;
        if !term.dest_addr_constrained || (term.dest_except && term.dest_v4.is_empty()) {
            dst_choices.push((0, 0));
        } else if !term.dest_except && term.dest_v4.len() <= MAX_PREFIX_EXPAND {
            for p in &term.dest_v4 {
                dst_choices.push((p.prefix_len(), p.network_u32()));
            }
        } else {
            dst_choices.push((0, 0));
            exact_dst = false;
        }

        let (mut proto_choices, mut exact_proto) = extract_proto_choices(term);
        let (sp_choice, exact_sp) = extract_port_choice(
            term.source_port_constrained,
            term.source_port_except,
            &term.source_ports,
        );
        let (dp_choice, exact_dp) = extract_port_choice(
            term.dest_port_constrained,
            term.dest_port_except,
            &term.dest_ports,
        );

        // Bound Cartesian expansion so a multi-prefix x multi-proto term never blows up memory.
        while src_choices.len() * dst_choices.len() * proto_choices.len() > MAX_CARTESIAN_EXPAND {
            if proto_choices.len() > 1 {
                proto_choices.clear();
                proto_choices.push(None);
                exact_proto = false;
            } else if src_choices.len() >= dst_choices.len() && src_choices.len() > 1 {
                src_choices.clear();
                src_choices.push((0, 0));
                exact_src = false;
            } else {
                dst_choices.clear();
                dst_choices.push((0, 0));
                exact_dst = false;
            }
        }

        let port_mask = (if sp_choice.is_some() {
            PORT_MASK_SRC
        } else {
            0
        }) | (if dp_choice.is_some() {
            PORT_MASK_DST
        } else {
            0
        });
        let exact_all = exact_src
            && exact_dst
            && exact_proto
            && exact_sp
            && exact_dp
            && !term_has_extra_recheck(term);
        let packed_entry = (term_idx as u32) | if exact_all { EXACT_KEY_BIT } else { 0 };

        let all_wildcard = src_choices.len() == 1
            && src_choices[0].0 == 0
            && dst_choices.len() == 1
            && dst_choices[0].0 == 0
            && proto_choices.len() == 1
            && proto_choices[0].is_none()
            && port_mask == 0;
        if all_wildcard {
            fallback.push(term_idx as u32);
            continue;
        }

        for &(src_plen, src_net) in &src_choices {
            for &(dst_plen, dst_net) in &dst_choices {
                for &proto_opt in &proto_choices {
                    let sk = ShapeKey {
                        src_plen,
                        dst_plen,
                        has_proto: proto_opt.is_some(),
                        port_mask,
                    };
                    let key = TssKey4 {
                        src: src_net,
                        dst: dst_net,
                        src_port: sp_choice.unwrap_or(0),
                        dst_port: dp_choice.unwrap_or(0),
                        proto: proto_opt.unwrap_or(0),
                        _pad: [0; 3],
                    };
                    buckets.entry(sk).or_default().push((key, packed_entry));
                }
            }
        }
    }

    let mut shapes: Vec<(ShapeKey, TssShape4)> = buckets
        .into_iter()
        .map(|(sk, ents)| (sk, build_shape_v4(sk, ents)))
        .collect();
    shapes.sort_by(|a, b| {
        a.1.min_priority
            .cmp(&b.1.min_priority)
            .then_with(|| a.1.max_priority.cmp(&b.1.max_priority))
            .then_with(|| a.0.cmp(&b.0))
    });
    TssFamilyTable4 {
        shapes: shapes.into_iter().map(|(_, s)| s).collect(),
        fallback: fallback.into_boxed_slice(),
    }
}

fn build_shape_v4(sk: ShapeKey, mut ents: Vec<(TssKey4, u32)>) -> TssShape4 {
    ents.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| (a.1 & IDX_MASK).cmp(&(b.1 & IDX_MASK)))
    });
    ents.dedup_by(|a, b| a.0 == b.0 && (a.1 & IDX_MASK) == (b.1 & IDX_MASK));

    let mut min_priority = u32::MAX;
    let mut max_priority = 0u32;
    let mut entries = Vec::new();
    let mut groups: Vec<TssSlot4> = Vec::new();

    let mut i = 0;
    while i < ents.len() {
        let key = ents[i].0;
        let mut j = i;
        while j < ents.len() && ents[j].0 == key {
            let idx = ents[j].1 & IDX_MASK;
            if idx < min_priority {
                min_priority = idx;
            }
            if idx > max_priority {
                max_priority = idx;
            }
            j += 1;
        }
        let cnt = (j - i) as u32;
        if cnt == 1 {
            groups.push(TssSlot4 {
                key,
                off_or_entry: ents[i].1,
                cnt: 1,
            });
        } else {
            let off = entries.len() as u32;
            for &(_, packed) in &ents[i..j] {
                entries.push(packed);
            }
            groups.push(TssSlot4 {
                key,
                off_or_entry: off,
                cnt,
            });
        }
        i = j;
    }

    let size = table_size(groups.len());
    let slot_mask = size - 1;
    let mut slots = vec![TssSlot4::default(); size].into_boxed_slice();
    for g in groups {
        let mut h = hash4(&g.key) & slot_mask;
        while slots[h].cnt != 0 {
            h = (h + 1) & slot_mask;
        }
        slots[h] = g;
    }

    TssShape4 {
        min_priority,
        max_priority,
        src_mask: mask_v4(sk.src_plen),
        dst_mask: mask_v4(sk.dst_plen),
        has_proto: sk.has_proto,
        port_mask: sk.port_mask,
        slot_mask,
        slots,
        entries: entries.into_boxed_slice(),
    }
}

fn build_table_v6(terms: &[FilterTerm]) -> TssFamilyTable6 {
    let mut buckets: FxHashMap<ShapeKey, Vec<(TssKey6, u32)>> = FxHashMap::default();
    let mut fallback: Vec<u32> = Vec::new();

    for (term_idx, term) in terms.iter().enumerate() {
        if term_is_statically_unsatisfiable_common(term) {
            continue;
        }
        if term.source_addr_constrained && !term.source_except && term.source_v6.is_empty() {
            continue;
        }
        if term.dest_addr_constrained && !term.dest_except && term.dest_v6.is_empty() {
            continue;
        }

        let mut src_choices: smallvec::SmallVec<[(u8, u128); 4]> = smallvec::SmallVec::new();
        let mut exact_src = true;
        if !term.source_addr_constrained || (term.source_except && term.source_v6.is_empty()) {
            src_choices.push((0, 0));
        } else if !term.source_except && term.source_v6.len() <= MAX_PREFIX_EXPAND {
            for p in &term.source_v6 {
                src_choices.push((p.prefix_len(), p.network_u128()));
            }
        } else {
            src_choices.push((0, 0));
            exact_src = false;
        }

        let mut dst_choices: smallvec::SmallVec<[(u8, u128); 4]> = smallvec::SmallVec::new();
        let mut exact_dst = true;
        if !term.dest_addr_constrained || (term.dest_except && term.dest_v6.is_empty()) {
            dst_choices.push((0, 0));
        } else if !term.dest_except && term.dest_v6.len() <= MAX_PREFIX_EXPAND {
            for p in &term.dest_v6 {
                dst_choices.push((p.prefix_len(), p.network_u128()));
            }
        } else {
            dst_choices.push((0, 0));
            exact_dst = false;
        }

        let (mut proto_choices, mut exact_proto) = extract_proto_choices(term);
        let (sp_choice, exact_sp) = extract_port_choice(
            term.source_port_constrained,
            term.source_port_except,
            &term.source_ports,
        );
        let (dp_choice, exact_dp) = extract_port_choice(
            term.dest_port_constrained,
            term.dest_port_except,
            &term.dest_ports,
        );

        while src_choices.len() * dst_choices.len() * proto_choices.len() > MAX_CARTESIAN_EXPAND {
            if proto_choices.len() > 1 {
                proto_choices.clear();
                proto_choices.push(None);
                exact_proto = false;
            } else if src_choices.len() >= dst_choices.len() && src_choices.len() > 1 {
                src_choices.clear();
                src_choices.push((0, 0));
                exact_src = false;
            } else {
                dst_choices.clear();
                dst_choices.push((0, 0));
                exact_dst = false;
            }
        }

        let port_mask = (if sp_choice.is_some() {
            PORT_MASK_SRC
        } else {
            0
        }) | (if dp_choice.is_some() {
            PORT_MASK_DST
        } else {
            0
        });
        let exact_all = exact_src
            && exact_dst
            && exact_proto
            && exact_sp
            && exact_dp
            && !term_has_extra_recheck(term);
        let packed_entry = (term_idx as u32) | if exact_all { EXACT_KEY_BIT } else { 0 };

        let all_wildcard = src_choices.len() == 1
            && src_choices[0].0 == 0
            && dst_choices.len() == 1
            && dst_choices[0].0 == 0
            && proto_choices.len() == 1
            && proto_choices[0].is_none()
            && port_mask == 0;
        if all_wildcard {
            fallback.push(term_idx as u32);
            continue;
        }

        for &(src_plen, src_net) in &src_choices {
            for &(dst_plen, dst_net) in &dst_choices {
                for &proto_opt in &proto_choices {
                    let sk = ShapeKey {
                        src_plen,
                        dst_plen,
                        has_proto: proto_opt.is_some(),
                        port_mask,
                    };
                    let key = TssKey6 {
                        src: src_net,
                        dst: dst_net,
                        src_port: sp_choice.unwrap_or(0),
                        dst_port: dp_choice.unwrap_or(0),
                        proto: proto_opt.unwrap_or(0),
                        _pad: [0; 3],
                    };
                    buckets.entry(sk).or_default().push((key, packed_entry));
                }
            }
        }
    }

    let mut shapes: Vec<(ShapeKey, TssShape6)> = buckets
        .into_iter()
        .map(|(sk, ents)| (sk, build_shape_v6(sk, ents)))
        .collect();
    shapes.sort_by(|a, b| {
        a.1.min_priority
            .cmp(&b.1.min_priority)
            .then_with(|| a.1.max_priority.cmp(&b.1.max_priority))
            .then_with(|| a.0.cmp(&b.0))
    });
    TssFamilyTable6 {
        shapes: shapes.into_iter().map(|(_, s)| s).collect(),
        fallback: fallback.into_boxed_slice(),
    }
}

fn build_shape_v6(sk: ShapeKey, mut ents: Vec<(TssKey6, u32)>) -> TssShape6 {
    ents.sort_unstable_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| (a.1 & IDX_MASK).cmp(&(b.1 & IDX_MASK)))
    });
    ents.dedup_by(|a, b| a.0 == b.0 && (a.1 & IDX_MASK) == (b.1 & IDX_MASK));

    let mut min_priority = u32::MAX;
    let mut max_priority = 0u32;
    let mut entries = Vec::new();
    let mut groups: Vec<TssSlot6> = Vec::new();

    let mut i = 0;
    while i < ents.len() {
        let key = ents[i].0;
        let mut j = i;
        while j < ents.len() && ents[j].0 == key {
            let idx = ents[j].1 & IDX_MASK;
            if idx < min_priority {
                min_priority = idx;
            }
            if idx > max_priority {
                max_priority = idx;
            }
            j += 1;
        }
        let cnt = (j - i) as u32;
        if cnt == 1 {
            groups.push(TssSlot6 {
                key,
                off_or_entry: ents[i].1,
                cnt: 1,
            });
        } else {
            let off = entries.len() as u32;
            for &(_, packed) in &ents[i..j] {
                entries.push(packed);
            }
            groups.push(TssSlot6 {
                key,
                off_or_entry: off,
                cnt,
            });
        }
        i = j;
    }

    let size = table_size(groups.len());
    let slot_mask = size - 1;
    let mut slots = vec![TssSlot6::default(); size].into_boxed_slice();
    for g in groups {
        let mut h = hash6(&g.key) & slot_mask;
        while slots[h].cnt != 0 {
            h = (h + 1) & slot_mask;
        }
        slots[h] = g;
    }

    TssShape6 {
        min_priority,
        max_priority,
        src_mask: mask_v6(sk.src_plen),
        dst_mask: mask_v6(sk.dst_plen),
        has_proto: sk.has_proto,
        port_mask: sk.port_mask,
        slot_mask,
        slots,
        entries: entries.into_boxed_slice(),
    }
}

impl TssFamilyTable4 {
    #[inline]
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature"
    )]
    fn find_first_match(
        &self,
        terms: &[FilterTerm],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        dscp: u8,
        extra: TermMatchExtra<'_>,
        min_idx: usize,
    ) -> Option<usize> {
        let src_bits = u32::from(src_ip);
        let dst_bits = u32::from(dst_ip);
        let resolved_proto = if protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4
            && extra.native_fragment_sentinel
        {
            extra.fragment_protocol
        } else {
            Some(protocol)
        };
        let ports_valid = crate::ip_proto::has_l4_ports(protocol)
            && !(extra.is_fragment && !extra.l4_present)
            && !extra.ports_unknown;

        let mut best: usize = usize::MAX;
        let mut fb_pos = if self.fallback.is_empty() || min_idx == 0 {
            0
        } else {
            self.fallback
                .partition_point(|&idx| (idx as usize) < min_idx)
        };

        for shape in self.shapes.iter() {
            let shape_min = shape.min_priority as usize;
            while fb_pos < self.fallback.len() {
                let fb_idx = self.fallback[fb_pos] as usize;
                if fb_idx >= shape_min || fb_idx >= best {
                    break;
                }
                fb_pos += 1;
                if term_matches_family::<V4Family>(
                    &terms[fb_idx],
                    src_ip,
                    dst_ip,
                    protocol,
                    src_port,
                    dst_port,
                    dscp,
                    extra,
                ) {
                    return Some(fb_idx);
                }
            }
            if best <= shape_min {
                break;
            }
            if (shape.max_priority as usize) < min_idx {
                continue;
            }
            let key_proto = if shape.has_proto {
                match resolved_proto {
                    Some(p) => p,
                    None => continue,
                }
            } else {
                0
            };
            if shape.port_mask != 0 && !ports_valid {
                continue;
            }
            let key = TssKey4 {
                src: src_bits & shape.src_mask,
                dst: dst_bits & shape.dst_mask,
                src_port: if (shape.port_mask & PORT_MASK_SRC) != 0 {
                    src_port
                } else {
                    0
                },
                dst_port: if (shape.port_mask & PORT_MASK_DST) != 0 {
                    dst_port
                } else {
                    0
                },
                proto: key_proto,
                _pad: [0; 3],
            };
            let mut h = hash4(&key) & shape.slot_mask;
            loop {
                let slot = &shape.slots[h];
                if slot.cnt == 0 {
                    break;
                }
                if slot.key == key {
                    if slot.cnt == 1 {
                        let entry = slot.off_or_entry;
                        let idx = (entry & IDX_MASK) as usize;
                        if idx >= min_idx
                            && idx < best
                            && ((entry & EXACT_KEY_BIT) != 0
                                || term_matches_family::<V4Family>(
                                    &terms[idx],
                                    src_ip,
                                    dst_ip,
                                    protocol,
                                    src_port,
                                    dst_port,
                                    dscp,
                                    extra,
                                ))
                        {
                            best = idx;
                        }
                    } else {
                        let start = slot.off_or_entry as usize;
                        let end = start + slot.cnt as usize;
                        for &entry in &shape.entries[start..end] {
                            let idx = (entry & IDX_MASK) as usize;
                            if idx < min_idx {
                                continue;
                            }
                            if idx >= best {
                                break;
                            }
                            if (entry & EXACT_KEY_BIT) != 0
                                || term_matches_family::<V4Family>(
                                    &terms[idx],
                                    src_ip,
                                    dst_ip,
                                    protocol,
                                    src_port,
                                    dst_port,
                                    dscp,
                                    extra,
                                )
                            {
                                best = idx;
                                break;
                            }
                        }
                    }
                    break;
                }
                h = (h + 1) & shape.slot_mask;
            }
        }

        while fb_pos < self.fallback.len() {
            let fb_idx = self.fallback[fb_pos] as usize;
            if fb_idx >= best {
                break;
            }
            fb_pos += 1;
            if term_matches_family::<V4Family>(
                &terms[fb_idx],
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
                dscp,
                extra,
            ) {
                best = fb_idx;
                break;
            }
        }

        (best != usize::MAX).then_some(best)
    }
}

impl TssFamilyTable6 {
    #[inline]
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature"
    )]
    fn find_first_match(
        &self,
        terms: &[FilterTerm],
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        dscp: u8,
        extra: TermMatchExtra<'_>,
        min_idx: usize,
    ) -> Option<usize> {
        let src_bits = u128::from(src_ip);
        let dst_bits = u128::from(dst_ip);
        let resolved_proto = if protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4
            && extra.native_fragment_sentinel
        {
            extra.fragment_protocol
        } else {
            Some(protocol)
        };
        let ports_valid = crate::ip_proto::has_l4_ports(protocol)
            && !(extra.is_fragment && !extra.l4_present)
            && !extra.ports_unknown;

        let mut best: usize = usize::MAX;
        let mut fb_pos = if self.fallback.is_empty() || min_idx == 0 {
            0
        } else {
            self.fallback
                .partition_point(|&idx| (idx as usize) < min_idx)
        };

        for shape in self.shapes.iter() {
            let shape_min = shape.min_priority as usize;
            while fb_pos < self.fallback.len() {
                let fb_idx = self.fallback[fb_pos] as usize;
                if fb_idx >= shape_min || fb_idx >= best {
                    break;
                }
                fb_pos += 1;
                if term_matches_family::<V6Family>(
                    &terms[fb_idx],
                    src_ip,
                    dst_ip,
                    protocol,
                    src_port,
                    dst_port,
                    dscp,
                    extra,
                ) {
                    return Some(fb_idx);
                }
            }
            if best <= shape_min {
                break;
            }
            if (shape.max_priority as usize) < min_idx {
                continue;
            }
            let key_proto = if shape.has_proto {
                match resolved_proto {
                    Some(p) => p,
                    None => continue,
                }
            } else {
                0
            };
            if shape.port_mask != 0 && !ports_valid {
                continue;
            }
            let key = TssKey6 {
                src: src_bits & shape.src_mask,
                dst: dst_bits & shape.dst_mask,
                src_port: if (shape.port_mask & PORT_MASK_SRC) != 0 {
                    src_port
                } else {
                    0
                },
                dst_port: if (shape.port_mask & PORT_MASK_DST) != 0 {
                    dst_port
                } else {
                    0
                },
                proto: key_proto,
                _pad: [0; 3],
            };
            let mut h = hash6(&key) & shape.slot_mask;
            loop {
                let slot = &shape.slots[h];
                if slot.cnt == 0 {
                    break;
                }
                if slot.key == key {
                    if slot.cnt == 1 {
                        let entry = slot.off_or_entry;
                        let idx = (entry & IDX_MASK) as usize;
                        if idx >= min_idx
                            && idx < best
                            && ((entry & EXACT_KEY_BIT) != 0
                                || term_matches_family::<V6Family>(
                                    &terms[idx],
                                    src_ip,
                                    dst_ip,
                                    protocol,
                                    src_port,
                                    dst_port,
                                    dscp,
                                    extra,
                                ))
                        {
                            best = idx;
                        }
                    } else {
                        let start = slot.off_or_entry as usize;
                        let end = start + slot.cnt as usize;
                        for &entry in &shape.entries[start..end] {
                            let idx = (entry & IDX_MASK) as usize;
                            if idx < min_idx {
                                continue;
                            }
                            if idx >= best {
                                break;
                            }
                            if (entry & EXACT_KEY_BIT) != 0
                                || term_matches_family::<V6Family>(
                                    &terms[idx],
                                    src_ip,
                                    dst_ip,
                                    protocol,
                                    src_port,
                                    dst_port,
                                    dscp,
                                    extra,
                                )
                            {
                                best = idx;
                                break;
                            }
                        }
                    }
                    break;
                }
                h = (h + 1) & shape.slot_mask;
            }
        }

        while fb_pos < self.fallback.len() {
            let fb_idx = self.fallback[fb_pos] as usize;
            if fb_idx >= best {
                break;
            }
            fb_pos += 1;
            if term_matches_family::<V6Family>(
                &terms[fb_idx],
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
                dscp,
                extra,
            ) {
                best = fb_idx;
                break;
            }
        }

        (best != usize::MAX).then_some(best)
    }
}
