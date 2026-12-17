//! Lock-free 2-level indexed MPLS LFIB (Label Forwarding Information Base).
//!
//! Lookup is O(1), zero-lock, and zero-allocation:
//! - Key is 21 bits: `(label << 1) | (bos as u32)` (0..2,097,152).
//! - Split into 512 directory chunks of 4,096 dense `u32` slot indices (`16 KiB`
//!   per active chunk; `EMPTY_SLOT = u32::MAX`) indexing into `entries: Vec<MplsLfibEntry>`.
//! - `MplsLfib::empty()` allocates zero chunks (`chunks: Vec::new()`).
//! - Per-label and aggregate counters are 64-byte cache-line aligned (`#[repr(align(64))]`)
//!   and preserved across snapshot rebuilds via `MplsLfibBuilder::with_previous`.
//! - IP-to-MPLS imposition entries are stored in prefix-bound LPM tables keyed by
//!   `routing_domain: u32` (0 = global `inet.0`/`inet6.0`) with zero per-packet allocations.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use super::{
    MPLS_LABEL_FIRST_UNRESERVED, MPLS_LABEL_IPV4_EXPLICIT_NULL, MPLS_LABEL_IPV6_EXPLICIT_NULL,
    MPLS_LABEL_MAX, MPLS_LABEL_ROUTER_ALERT, MPLS_MAX_STACK_DEPTH, is_valid_wire_label, lfib_key,
};

const LFIB_CHUNK_BITS: u32 = 12;
const LFIB_CHUNK_SIZE: usize = 1 << LFIB_CHUNK_BITS; // 4096
const LFIB_CHUNK_MASK: usize = LFIB_CHUNK_SIZE - 1;
const LFIB_NUM_CHUNKS: usize = (1 << 21) / LFIB_CHUNK_SIZE; // 512
const EMPTY_SLOT: u32 = u32::MAX;

type LfibChunk = Box<[u32; LFIB_CHUNK_SIZE]>;

/// Cache-line-isolated atomic counter to prevent false sharing across worker cores.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct CacheAlignedCounter(AtomicU64);

impl CacheAlignedCounter {
    #[inline(always)]
    pub(crate) fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline(always)]
    pub(crate) fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    #[inline(always)]
    pub(crate) fn load(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// TTL propagation mode across MPLS imposition, swap, and disposition (RFC 3443).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum MplsTtlMode {
    /// Uniform mode: copy/propagate TTL between inner IP and outer MPLS label.
    #[default]
    Uniform,
    /// Pipe mode: decouple outer transport TTL (default 255 on push); inner TTL
    /// decremented independently at ingress/egress LERs.
    Pipe,
}

/// Payload family hint for PHP/Pop/VrfPop validation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum MplsPayloadHint {
    #[default]
    Any,
    Ipv4,
    Ipv6,
}

/// Reason an MPLS packet was dropped in the dataplane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MplsDropReason {
    DisabledInterface,
    Malformed,
    StackDepthExceeded,
    TtlExpired,
    ReservedLabel,
    LabelMiss,
    PayloadVersionMismatch,
    MtuExceeded,
    NoNeighbor,
}

/// Resolved egress nexthop for an MPLS Swap or PHP action.
/// Supports mixed WCMP paths where one member swaps labels (`is_php = false`)
/// and another member performs implicit-null PHP (`is_php = true`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MplsNexthop {
    pub(crate) egress_ifindex: i32,
    pub(crate) tx_ifindex: i32,
    pub(crate) vlan_id: u16,
    pub(crate) mtu: u16,
    pub(crate) redundancy_group: i32,
    pub(crate) src_mac: [u8; 6],
    /// Static neighbor MAC from snapshot; `[0; 6]` triggers live `ShardedNeighborMap` lookup.
    pub(crate) dst_mac: [u8; 6],
    pub(crate) next_hop_ip: Option<IpAddr>,
    pub(crate) weight: u16,
    /// Outgoing label stack for this path (outermost first); empty iff `is_php == true`.
    pub(crate) out_labels: SmallVec<[u32; 4]>,
    /// True when this path performs Penultimate Hop Popping (implicit-null label 3).
    pub(crate) is_php: bool,
}

/// Forwarding action stored in an LFIB entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MplsAction {
    /// Swap incoming top label with each selected path's `out_labels`, or perform
    /// per-path PHP when a mixed WCMP member has `is_php == true`.
    Swap {
        paths: SmallVec<[MplsNexthop; 2]>,
        ttl_mode: MplsTtlMode,
        exp_override: Option<u8>,
        total_weight: u32,
    },
    /// Penultimate Hop Popping: strip top label, rewrite EtherType to 0x0800/0x86dd
    /// when BoS=1 (or keep 0x8847 when BoS=0), and forward directly via nexthop.
    Php {
        paths: SmallVec<[MplsNexthop; 2]>,
        payload: MplsPayloadHint,
        ttl_mode: MplsTtlMode,
        total_weight: u32,
    },
    /// Ultimate Pop: strip BoS label and dispatch inner IPv4/IPv6 packet into the
    /// dataplane FIB (`table_id == 0` -> global `inet.0`/`inet6.0`, else target VRF).
    Pop {
        payload: MplsPayloadHint,
        table_id: u32,
        vrf_table: Option<String>,
        ttl_mode: MplsTtlMode,
    },
    /// L3VPN VRF disposition: strip BoS label and dispatch inner IPv4/IPv6 packet
    /// into the named target VRF/routing-instance FIB (`table_id != 0`).
    VrfPop {
        table_id: u32,
        vrf_table: String,
        payload: MplsPayloadHint,
        ttl_mode: MplsTtlMode,
    },
    /// Explicit drop (reserved labels 1/4..15, administrative blackhole, etc.).
    Drop(MplsDropReason),
}

/// Per-label atomic packet and byte counters, isolated on its own 64-byte cache line.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct MplsLabelCounters {
    pub(crate) packets: AtomicU64,
    pub(crate) bytes: AtomicU64,
}

impl MplsLabelCounters {
    #[inline(always)]
    pub(crate) fn record(&self, pkt_bytes: u64) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(pkt_bytes, Ordering::Relaxed);
    }

    #[inline(always)]
    pub(crate) fn snapshot(&self) -> (u64, u64) {
        (
            self.packets.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
        )
    }
}

/// One LFIB forwarding entry.
#[derive(Clone, Debug)]
pub(crate) struct MplsLfibEntry {
    pub(crate) action: MplsAction,
    pub(crate) counters: Arc<MplsLabelCounters>,
}

/// Aggregate MPLS dataplane counters exported in status & Prometheus metrics.
/// Each hot counter sits on its own 64-byte cache line to avoid cross-core contention.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct MplsAggregateCounters {
    pub(crate) switched_packets: CacheAlignedCounter,
    pub(crate) switched_bytes: CacheAlignedCounter,
    pub(crate) imposed_packets: CacheAlignedCounter,
    pub(crate) imposed_bytes: CacheAlignedCounter,
    pub(crate) disposed_v4_packets: CacheAlignedCounter,
    pub(crate) disposed_v6_packets: CacheAlignedCounter,
    pub(crate) disposed_bytes: CacheAlignedCounter,
    pub(crate) ttl_expired_drops: CacheAlignedCounter,
    pub(crate) ttl_exceeded_icmp_tx: CacheAlignedCounter,
    pub(crate) label_miss_drops: CacheAlignedCounter,
    pub(crate) reserved_label_drops: CacheAlignedCounter,
    pub(crate) stack_depth_drops: CacheAlignedCounter,
    pub(crate) malformed_drops: CacheAlignedCounter,
    pub(crate) disabled_if_drops: CacheAlignedCounter,
    pub(crate) multicast_drops: CacheAlignedCounter,
    pub(crate) mtu_exceeded_drops: CacheAlignedCounter,
    pub(crate) no_neighbor_drops: CacheAlignedCounter,
    pub(crate) ha_standby_drops: CacheAlignedCounter,
}

/// Label imposition rule for IPv4/IPv6 routes entering an MPLS LSP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MplsImpositionEntry {
    pub(crate) out_labels: SmallVec<[u32; 4]>,
    pub(crate) ttl_mode: MplsTtlMode,
    pub(crate) exp_override: Option<u8>,
}

/// Prefix-bound IPv4 imposition rule (zero-alloc LPM match on egress).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MplsImpositionV4 {
    pub(crate) net: u32,
    pub(crate) mask: u32,
    pub(crate) prefix_len: u8,
    pub(crate) next_hop: Option<Ipv4Addr>,
    pub(crate) egress_ifindex: i32,
    pub(crate) entry: MplsImpositionEntry,
}

/// Prefix-bound IPv6 imposition rule (zero-alloc LPM match on egress).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MplsImpositionV6 {
    pub(crate) net: u128,
    pub(crate) mask: u128,
    pub(crate) prefix_len: u8,
    pub(crate) next_hop: Option<Ipv6Addr>,
    pub(crate) egress_ifindex: i32,
    pub(crate) entry: MplsImpositionEntry,
}

/// Exported metadata for status reporting (`show mpls label-table` / REST).
#[derive(Clone, Debug)]
pub(crate) struct MplsLabelMeta {
    pub(crate) in_label: u32,
    pub(crate) bos: bool,
    pub(crate) action_name: String,
    pub(crate) out_labels: Vec<u32>,
    pub(crate) next_hops: Vec<String>,
    pub(crate) egress_interfaces: Vec<String>,
    pub(crate) payload: String,
    pub(crate) table: String,
    pub(crate) table_id: u32,
    pub(crate) ttl_mode: String,
    pub(crate) source: String,
    pub(crate) counters: Arc<MplsLabelCounters>,
}

/// Configured (static) MPLS inputs retained on `MplsLfib` so incremental
/// `sync_mpls_routes` can rebuild the LFIB against the live `ForwardingState`
/// without requiring a full config snapshot commit, preserving deterministic
/// static-over-dynamic precedence and monotonic counters (#19810).
#[derive(Clone, Debug, Default)]
pub(crate) struct MplsStaticBase {
    pub(crate) name_to_ifindex: FxHashMap<String, i32>,
    pub(crate) enabled_interfaces: Vec<(i32, String)>,
    pub(crate) static_label_routes: Vec<crate::protocol::MplsLabelRouteSnapshot>,
    pub(crate) imposition_routes: Vec<crate::protocol::MplsImpositionRouteSnapshot>,
    /// Latest dynamic routes applied by `sync_mpls_routes`, retained across partial
    /// or full `apply_snapshot` rebuilds while MPLS remains configured (#19810).
    pub(crate) live_dynamic_routes: Vec<crate::protocol::MplsLabelRouteSnapshot>,
    pub(crate) has_live_dynamic_sync: bool,
}

/// Returns true when a label route provenance tag represents a dynamic kernel/FRR
/// AF_MPLS route rather than a configured static MPLS route (#19810).
pub(crate) fn is_dynamic_mpls_source(source: &str) -> bool {
    matches!(
        source.trim().to_ascii_lowercase().as_str(),
        "kernel"
            | "kernel-static"
            | "ldp"
            | "bgp"
            | "sr-mpls"
            | "isis"
            | "ospf"
            | "zebra"
            | "dynamic"
    )
}

/// Immutable, lock-free MPLS forwarding table stored in `ForwardingState`.
#[derive(Debug)]
pub(crate) struct MplsLfib {
    /// True iff any MPLS interface, label route, or imposition rule is active.
    pub(crate) has_mpls: bool,
    /// True iff any IP-to-MPLS imposition route is installed (fast egress gate).
    pub(crate) has_imposition: bool,
    /// Logical ifindexes with `family mpls` / `protocols mpls interface` enabled.
    pub(crate) enabled_ifindexes: FxHashSet<i32>,
    /// Interface names with MPLS enabled (for status export).
    pub(crate) enabled_interfaces: Vec<String>,
    /// 2-level chunk directory (512 * 4096 = 2^21 dense slot indices); empty when disabled.
    chunks: Vec<Option<LfibChunk>>,
    /// Dense array of LFIB entries indexed by chunk slots.
    entries: Vec<MplsLfibEntry>,
    /// Prefix-bound IPv4 imposition tables keyed by `routing_domain` (0 = global).
    imposition_v4: FxHashMap<u32, Vec<MplsImpositionV4>>,
    /// Prefix-bound IPv6 imposition tables keyed by `routing_domain` (0 = global).
    imposition_v6: FxHashMap<u32, Vec<MplsImpositionV6>>,
    /// Deterministic sorted list of operator/dynamic label metadata for status export.
    pub(crate) label_meta: Vec<MplsLabelMeta>,
    /// Aggregate atomic counters (shared across rebuilds for monotonic metrics).
    pub(crate) stats: Arc<MplsAggregateCounters>,
    /// Retained static config base for incremental `sync_mpls_routes` rebuilds (#19810).
    pub(crate) static_base: MplsStaticBase,
}

impl Default for MplsLfib {
    fn default() -> Self {
        Self::empty()
    }
}

impl MplsLfib {
    /// Zero-allocation empty LFIB used when MPLS is not configured.
    pub(crate) fn empty() -> Self {
        Self::empty_with_stats(Arc::new(MplsAggregateCounters::default()))
    }

    /// Zero-allocation empty LFIB preserving existing aggregate stats counters.
    pub(crate) fn empty_with_stats(stats: Arc<MplsAggregateCounters>) -> Self {
        Self {
            has_mpls: false,
            has_imposition: false,
            enabled_ifindexes: FxHashSet::default(),
            enabled_interfaces: Vec::new(),
            chunks: Vec::new(),
            entries: Vec::new(),
            imposition_v4: FxHashMap::default(),
            imposition_v6: FxHashMap::default(),
            label_meta: Vec::new(),
            stats,
            static_base: MplsStaticBase::default(),
        }
    }

    #[inline(always)]
    pub(crate) fn is_interface_enabled(&self, ifindex: i32) -> bool {
        self.has_mpls && self.enabled_ifindexes.contains(&ifindex)
    }

    /// O(1) lock-free LFIB lookup by `(label, bos)`.
    #[inline(always)]
    pub(crate) fn lookup(&self, label: u32, bos: bool) -> Option<&MplsLfibEntry> {
        if self.chunks.is_empty() {
            return None;
        }
        let key = lfib_key(label, bos) as usize;
        let chunk_idx = key >> LFIB_CHUNK_BITS;
        let slot_idx = key & LFIB_CHUNK_MASK;
        let chunk = self.chunks.get(chunk_idx)?.as_ref()?;
        let entry_idx = chunk[slot_idx];
        if entry_idx == EMPTY_SLOT {
            return None;
        }
        self.entries.get(entry_idx as usize)
    }

    /// Zero-allocation prefix-bound LPM lookup for IP-to-MPLS egress label imposition.
    /// Matches longest prefix in `routing_domain` (0 = global `inet.0`/`inet6.0`);
    /// when a rule specifies `next_hop` or `egress_ifindex`, requires those to match
    /// the resolved forwarding nexthop/egress interface as well.
    #[cfg(test)]
    #[inline]
    pub(crate) fn lookup_imposition(
        &self,
        dst_ip: IpAddr,
        routing_domain: u32,
        egress_ifindex: i32,
        next_hop: Option<IpAddr>,
    ) -> Option<&MplsImpositionEntry> {
        self.lookup_imposition_with_min_prefix_len(
            dst_ip,
            routing_domain,
            egress_ifindex,
            next_hop,
            0,
        )
    }

    /// #20029: Prefix-bound LPM lookup requiring the matched imposition rule to
    /// be at least as specific as the winning FIB route (`rule.prefix_len >=
    /// min_prefix_len`). Because rules are sorted descending by `prefix_len`,
    /// the scan terminates immediately once `rule.prefix_len < min_prefix_len`.
    #[inline]
    pub(crate) fn lookup_imposition_with_min_prefix_len(
        &self,
        dst_ip: IpAddr,
        routing_domain: u32,
        egress_ifindex: i32,
        next_hop: Option<IpAddr>,
        min_prefix_len: u8,
    ) -> Option<&MplsImpositionEntry> {
        if !self.has_imposition {
            return None;
        }
        match dst_ip {
            IpAddr::V4(v4) => {
                let rules = self.imposition_v4.get(&routing_domain)?;
                let dst_bits = u32::from(v4);
                let nh_v4 = match next_hop {
                    Some(IpAddr::V4(ip)) => Some(ip),
                    _ => None,
                };
                for rule in rules {
                    if rule.prefix_len < min_prefix_len {
                        break;
                    }
                    if (dst_bits & rule.mask) != rule.net {
                        continue;
                    }
                    if let Some(req_nh) = rule.next_hop
                        && nh_v4 != Some(req_nh)
                    {
                        continue;
                    }
                    if rule.egress_ifindex > 0 && rule.egress_ifindex != egress_ifindex {
                        continue;
                    }
                    return Some(&rule.entry);
                }
                None
            }
            IpAddr::V6(v6) => {
                let rules = self.imposition_v6.get(&routing_domain)?;
                let dst_bits = u128::from(v6);
                let nh_v6 = match next_hop {
                    Some(IpAddr::V6(ip)) => Some(ip),
                    _ => None,
                };
                for rule in rules {
                    if rule.prefix_len < min_prefix_len {
                        break;
                    }
                    if (dst_bits & rule.mask) != rule.net {
                        continue;
                    }
                    if let Some(req_nh) = rule.next_hop
                        && nh_v6 != Some(req_nh)
                    {
                        continue;
                    }
                    if rule.egress_ifindex > 0 && rule.egress_ifindex != egress_ifindex {
                        continue;
                    }
                    return Some(&rule.entry);
                }
                None
            }
        }
    }

    /// #20029: fast zero-alloc pre-filter before walking FIB tables — returns
    /// `true` iff ANY routing domain contains an imposition rule matching
    /// `(dst_ip, egress_ifindex, next_hop)` so non-imposition flows skip FIB walks.
    #[inline]
    pub(crate) fn has_imposition_candidate(
        &self,
        dst_ip: IpAddr,
        egress_ifindex: i32,
        next_hop: Option<IpAddr>,
    ) -> bool {
        if !self.has_imposition {
            return false;
        }
        match dst_ip {
            IpAddr::V4(v4) => {
                if self.imposition_v4.is_empty() {
                    return false;
                }
                let dst_bits = u32::from(v4);
                let nh_v4 = match next_hop {
                    Some(IpAddr::V4(ip)) => Some(ip),
                    _ => None,
                };
                self.imposition_v4.values().any(|rules| {
                    rules.iter().any(|rule| {
                        (dst_bits & rule.mask) == rule.net
                            && rule.next_hop.is_none_or(|req_nh| nh_v4 == Some(req_nh))
                            && (rule.egress_ifindex <= 0 || rule.egress_ifindex == egress_ifindex)
                    })
                })
            }
            IpAddr::V6(v6) => {
                if self.imposition_v6.is_empty() {
                    return false;
                }
                let dst_bits = u128::from(v6);
                let nh_v6 = match next_hop {
                    Some(IpAddr::V6(ip)) => Some(ip),
                    _ => None,
                };
                self.imposition_v6.values().any(|rules| {
                    rules.iter().any(|rule| {
                        (dst_bits & rule.mask) == rule.net
                            && rule.next_hop.is_none_or(|req_nh| nh_v6 == Some(req_nh))
                            && (rule.egress_ifindex <= 0 || rule.egress_ifindex == egress_ifindex)
                    })
                })
            }
        }
    }

    /// Stack-buffered, zero-allocation weighted ECMP/WCMP nexthop selection that
    /// resolves each candidate path at most ONCE per packet (#19666/#19667),
    /// eliminating redundant live neighbor lookups and selection-to-MAC TOCTOU races.
    #[inline]
    pub(crate) fn select_nexthop_resolved<'a, F>(
        paths: &'a [MplsNexthop],
        flow_hash: u32,
        mut resolve: F,
    ) -> Option<(&'a MplsNexthop, [u8; 6])>
    where
        F: FnMut(&MplsNexthop) -> Option<[u8; 6]>,
    {
        if paths.is_empty() {
            return None;
        }
        if paths.len() == 1 {
            let path = &paths[0];
            return resolve(path).map(|mac| (path, mac));
        }
        const INLINE_CAP: usize = 32;
        if paths.len() <= INLINE_CAP {
            let mut resolved_idx = [0usize; INLINE_CAP];
            let mut resolved_mac = [[0u8; 6]; INLINE_CAP];
            let mut resolved_weight = [0u32; INLINE_CAP];
            let mut count = 0usize;
            let mut eligible_weight = 0u32;
            for (idx, path) in paths.iter().enumerate() {
                if let Some(mac) = resolve(path) {
                    let w = u32::from(path.weight.max(1));
                    resolved_idx[count] = idx;
                    resolved_mac[count] = mac;
                    resolved_weight[count] = w;
                    count += 1;
                    eligible_weight = eligible_weight.saturating_add(w);
                }
            }
            if count == 0 || eligible_weight == 0 {
                return None;
            }
            if count == 1 || eligible_weight <= 1 {
                return Some((&paths[resolved_idx[0]], resolved_mac[0]));
            }
            let target = flow_hash % eligible_weight;
            let mut acc = 0u32;
            for i in 0..count {
                acc = acc.saturating_add(resolved_weight[i]);
                if target < acc {
                    return Some((&paths[resolved_idx[i]], resolved_mac[i]));
                }
            }
            return Some((&paths[resolved_idx[0]], resolved_mac[0]));
        }
        // #20732: overflow (>32 paths) retains each resolved `(idx, mac, weight)`
        // tuple ONCE in a thread-local reusable worker scratch buffer (falling back
        // to a local Vec if reentrantly borrowed) so every candidate path is resolved
        // at most once per packet with zero steady-state per-packet heap allocations
        // and zero stale pass-1 fallback MACs.
        thread_local! {
            static OVERFLOW_NEXTHOP_SCRATCH: std::cell::RefCell<Vec<(usize, [u8; 6], u32)>> =
                const { std::cell::RefCell::new(Vec::new()) };
        }
        let mut select_with_scratch =
            |scratch: &mut Vec<(usize, [u8; 6], u32)>| -> Option<(&'a MplsNexthop, [u8; 6])> {
                scratch.clear();
                if scratch.capacity() < paths.len() {
                    scratch.reserve(paths.len());
                }
                let mut eligible_weight = 0u32;
                for (idx, path) in paths.iter().enumerate() {
                    if let Some(mac) = resolve(path) {
                        let w = u32::from(path.weight.max(1));
                        scratch.push((idx, mac, w));
                        eligible_weight = eligible_weight.saturating_add(w);
                    }
                }
                if scratch.is_empty() || eligible_weight == 0 {
                    return None;
                }
                if scratch.len() == 1 || eligible_weight <= 1 {
                    let (idx, mac, _) = scratch[0];
                    return Some((&paths[idx], mac));
                }
                let target = flow_hash % eligible_weight;
                let mut acc = 0u32;
                for &(idx, mac, w) in scratch.iter() {
                    acc = acc.saturating_add(w);
                    if target < acc {
                        return Some((&paths[idx], mac));
                    }
                }
                let (idx, mac, _) = scratch[0];
                Some((&paths[idx], mac))
            };
        OVERFLOW_NEXTHOP_SCRATCH.with(|cell| {
            if let Ok(mut scratch) = cell.try_borrow_mut() {
                select_with_scratch(&mut scratch)
            } else {
                let mut fallback = Vec::with_capacity(paths.len());
                select_with_scratch(&mut fallback)
            }
        })
    }
}

/// Builder for constructing an immutable `MplsLfib` snapshot.
pub(crate) struct MplsLfibBuilder {
    has_explicit_config: bool,
    enabled_ifindexes: FxHashSet<i32>,
    enabled_interfaces: Vec<String>,
    chunks: Vec<Option<LfibChunk>>,
    entries: Vec<MplsLfibEntry>,
    imposition_v4: FxHashMap<u32, Vec<MplsImpositionV4>>,
    imposition_v6: FxHashMap<u32, Vec<MplsImpositionV6>>,
    label_meta: Vec<MplsLabelMeta>,
    meta_index: FxHashMap<(u32, bool), usize>,
    prev_counters: FxHashMap<(u32, bool), Arc<MplsLabelCounters>>,
    stats: Arc<MplsAggregateCounters>,
    static_base: MplsStaticBase,
}

impl Default for MplsLfibBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl MplsLfibBuilder {
    pub(crate) fn new() -> Self {
        Self::with_previous(None)
    }

    /// Creates a builder preserving aggregate and per-label atomic counters
    /// from `prev` so snapshot reloads never zero out monotonic counters.
    pub(crate) fn with_previous(prev: Option<&MplsLfib>) -> Self {
        let mut prev_counters = FxHashMap::default();
        let stats = if let Some(p) = prev {
            for meta in &p.label_meta {
                prev_counters.insert((meta.in_label, meta.bos), Arc::clone(&meta.counters));
            }
            Arc::clone(&p.stats)
        } else {
            Arc::new(MplsAggregateCounters::default())
        };
        Self {
            has_explicit_config: false,
            enabled_ifindexes: FxHashSet::default(),
            enabled_interfaces: Vec::new(),
            chunks: Vec::new(),
            entries: Vec::new(),
            imposition_v4: FxHashMap::default(),
            imposition_v6: FxHashMap::default(),
            label_meta: Vec::new(),
            meta_index: FxHashMap::default(),
            prev_counters,
            stats,
            static_base: MplsStaticBase::default(),
        }
    }

    pub(crate) fn set_static_base(&mut self, base: MplsStaticBase) {
        self.static_base = base;
    }

    fn ensure_chunks(&mut self) {
        if self.chunks.is_empty() {
            self.chunks = vec![None; LFIB_NUM_CHUNKS];
            self.install_reserved_defaults();
        }
    }

    fn install_reserved_defaults(&mut self) {
        // Explicit Null IPv4 (0, BoS=1) -> Pop IPv4.
        self.insert_raw(
            MPLS_LABEL_IPV4_EXPLICIT_NULL,
            true,
            MplsAction::Pop {
                payload: MplsPayloadHint::Ipv4,
                table_id: 0,
                vrf_table: None,
                ttl_mode: MplsTtlMode::Uniform,
            },
        );
        // Explicit Null IPv6 (2, BoS=1) -> Pop IPv6.
        self.insert_raw(
            MPLS_LABEL_IPV6_EXPLICIT_NULL,
            true,
            MplsAction::Pop {
                payload: MplsPayloadHint::Ipv6,
                table_id: 0,
                vrf_table: None,
                ttl_mode: MplsTtlMode::Uniform,
            },
        );
        // Router Alert (1) and reserved 4..15 -> explicit Drop for both BoS=0 and BoS=1.
        for lbl in [MPLS_LABEL_ROUTER_ALERT]
            .into_iter()
            .chain(4..MPLS_LABEL_FIRST_UNRESERVED)
        {
            self.insert_raw(lbl, false, MplsAction::Drop(MplsDropReason::ReservedLabel));
            self.insert_raw(lbl, true, MplsAction::Drop(MplsDropReason::ReservedLabel));
        }
    }

    fn insert_raw(&mut self, label: u32, bos: bool, action: MplsAction) -> Arc<MplsLabelCounters> {
        self.ensure_chunks();
        let key = lfib_key(label, bos) as usize;
        let chunk_idx = key >> LFIB_CHUNK_BITS;
        let slot_idx = key & LFIB_CHUNK_MASK;
        let chunk =
            self.chunks[chunk_idx].get_or_insert_with(|| Box::new([EMPTY_SLOT; LFIB_CHUNK_SIZE]));

        let counters = self
            .prev_counters
            .get(&(label, bos))
            .cloned()
            .unwrap_or_else(|| Arc::new(MplsLabelCounters::default()));

        let existing_slot = chunk[slot_idx];
        if existing_slot != EMPTY_SLOT {
            let entry = &mut self.entries[existing_slot as usize];
            entry.action = action;
            entry.counters = Arc::clone(&counters);
        } else {
            let idx = self.entries.len() as u32;
            self.entries.push(MplsLfibEntry {
                action,
                counters: Arc::clone(&counters),
            });
            chunk[slot_idx] = idx;
        }
        counters
    }

    pub(crate) fn add_enabled_interface(&mut self, ifindex: i32, name: String) {
        if ifindex <= 0 {
            return;
        }
        self.has_explicit_config = true;
        self.enabled_ifindexes.insert(ifindex);
        if !name.is_empty() && !self.enabled_interfaces.contains(&name) {
            self.enabled_interfaces.push(name);
        }
    }

    /// Installs an operator/dynamic label route for both BoS=0 and BoS=1 (or BoS=1
    /// only for Pop/VrfPop). Rejects reserved incoming labels (< 16) and > 20-bit labels.
    pub(crate) fn insert_route(
        &mut self,
        in_label: u32,
        action: MplsAction,
        out_labels_meta: Vec<u32>,
        next_hops_meta: Vec<String>,
        egress_ifaces_meta: Vec<String>,
        table_meta: String,
        source: String,
    ) -> Result<(), &'static str> {
        if !(MPLS_LABEL_FIRST_UNRESERVED..=MPLS_LABEL_MAX).contains(&in_label) {
            return Err("incoming MPLS label must be in 16..=1048575");
        }
        // Validate per-path label stacks on Swap actions (stack depth cap + legal wire labels).
        if let MplsAction::Swap { paths, .. } = &action {
            for p in paths {
                if !p.is_php {
                    if p.out_labels.is_empty() || p.out_labels.len() > MPLS_MAX_STACK_DEPTH {
                        return Err("swap path out_labels must be 1..=12 labels");
                    }
                    if p.out_labels.iter().any(|&l| !is_valid_wire_label(l)) {
                        return Err("swap path contains illegal reserved wire label");
                    }
                }
            }
        }
        self.has_explicit_config = true;

        let action_name = match &action {
            MplsAction::Swap { .. } => "swap",
            MplsAction::Php { .. } => "php",
            MplsAction::Pop { .. } => "pop",
            MplsAction::VrfPop { .. } => "vrf-pop",
            MplsAction::Drop(_) => "drop",
        }
        .to_string();
        let payload_meta = match &action {
            MplsAction::Php { payload, .. }
            | MplsAction::Pop { payload, .. }
            | MplsAction::VrfPop { payload, .. } => match payload {
                MplsPayloadHint::Any => "any",
                MplsPayloadHint::Ipv4 => "ipv4",
                MplsPayloadHint::Ipv6 => "ipv6",
            },
            MplsAction::Swap { .. } | MplsAction::Drop(_) => "",
        }
        .to_string();
        let table_id_meta = match &action {
            MplsAction::Pop { table_id, .. } | MplsAction::VrfPop { table_id, .. } => *table_id,
            _ => 0,
        };
        let ttl_mode_meta = match &action {
            MplsAction::Swap { ttl_mode, .. }
            | MplsAction::Php { ttl_mode, .. }
            | MplsAction::Pop { ttl_mode, .. }
            | MplsAction::VrfPop { ttl_mode, .. } => match ttl_mode {
                MplsTtlMode::Uniform => "uniform",
                MplsTtlMode::Pipe => "pipe",
            },
            MplsAction::Drop(_) => "",
        }
        .to_string();

        match &action {
            MplsAction::Pop { .. } | MplsAction::VrfPop { .. } => {
                // Clear any stale BoS=0 slot for this label (e.g. when a static Pop/VrfPop
                // overrides an earlier Swap/Php entry) for defense in depth (#19810).
                self.clear_slot(in_label, false);
                let counters = self.insert_raw(in_label, true, action);
                self.record_metadata(
                    in_label,
                    true,
                    action_name,
                    out_labels_meta,
                    next_hops_meta,
                    egress_ifaces_meta,
                    payload_meta,
                    table_meta,
                    table_id_meta,
                    ttl_mode_meta,
                    source,
                    counters,
                );
            }
            MplsAction::Swap { .. } | MplsAction::Php { .. } | MplsAction::Drop(_) => {
                // Share a single atomic counter across BoS=0 and BoS=1 so total
                // label traffic is accurately reported in status/metrics.
                let counters = self.insert_raw(in_label, true, action.clone());
                self.insert_raw_with_counters(in_label, false, action, Arc::clone(&counters));
                self.record_metadata(
                    in_label,
                    true,
                    action_name,
                    out_labels_meta,
                    next_hops_meta,
                    egress_ifaces_meta,
                    payload_meta,
                    table_meta,
                    table_id_meta,
                    ttl_mode_meta,
                    source,
                    counters,
                );
            }
        }
        Ok(())
    }

    fn clear_slot(&mut self, label: u32, bos: bool) {
        if self.chunks.is_empty() {
            return;
        }
        let key = lfib_key(label, bos) as usize;
        let chunk_idx = key >> LFIB_CHUNK_BITS;
        let slot_idx = key & LFIB_CHUNK_MASK;
        if let Some(Some(chunk)) = self.chunks.get_mut(chunk_idx) {
            chunk[slot_idx] = EMPTY_SLOT;
        }
    }

    fn insert_raw_with_counters(
        &mut self,
        label: u32,
        bos: bool,
        action: MplsAction,
        counters: Arc<MplsLabelCounters>,
    ) {
        self.ensure_chunks();
        let key = lfib_key(label, bos) as usize;
        let chunk_idx = key >> LFIB_CHUNK_BITS;
        let slot_idx = key & LFIB_CHUNK_MASK;
        let chunk =
            self.chunks[chunk_idx].get_or_insert_with(|| Box::new([EMPTY_SLOT; LFIB_CHUNK_SIZE]));
        let existing_slot = chunk[slot_idx];
        if existing_slot != EMPTY_SLOT {
            let entry = &mut self.entries[existing_slot as usize];
            entry.action = action;
            entry.counters = counters;
        } else {
            let idx = self.entries.len() as u32;
            self.entries.push(MplsLfibEntry { action, counters });
            chunk[slot_idx] = idx;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_metadata(
        &mut self,
        in_label: u32,
        bos: bool,
        action_name: String,
        out_labels: Vec<u32>,
        next_hops: Vec<String>,
        egress_interfaces: Vec<String>,
        payload: String,
        table: String,
        table_id: u32,
        ttl_mode: String,
        source: String,
        counters: Arc<MplsLabelCounters>,
    ) {
        let meta = MplsLabelMeta {
            in_label,
            bos,
            action_name,
            out_labels,
            next_hops,
            egress_interfaces,
            payload,
            table,
            table_id,
            ttl_mode,
            source,
            counters,
        };
        if let Some(&idx) = self.meta_index.get(&(in_label, bos)) {
            self.label_meta[idx] = meta;
        } else {
            let idx = self.label_meta.len();
            self.label_meta.push(meta);
            self.meta_index.insert((in_label, bos), idx);
        }
    }

    /// Registers a prefix-bound IPv4 imposition rule in `routing_domain` (0 = global).
    pub(crate) fn add_imposition_v4(
        &mut self,
        routing_domain: u32,
        prefix: Ipv4Addr,
        prefix_len: u8,
        next_hop: Option<Ipv4Addr>,
        egress_ifindex: i32,
        entry: MplsImpositionEntry,
    ) {
        if prefix_len > 32
            || entry.out_labels.is_empty()
            || entry.out_labels.len() > MPLS_MAX_STACK_DEPTH
            || entry.out_labels.iter().any(|&l| !is_valid_wire_label(l))
        {
            return;
        }
        self.has_explicit_config = true;
        let mask = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };
        let net = u32::from(prefix) & mask;
        self.imposition_v4
            .entry(routing_domain)
            .or_default()
            .push(MplsImpositionV4 {
                net,
                mask,
                prefix_len,
                next_hop,
                egress_ifindex,
                entry,
            });
    }

    /// Registers a prefix-bound IPv6 imposition rule in `routing_domain` (0 = global).
    pub(crate) fn add_imposition_v6(
        &mut self,
        routing_domain: u32,
        prefix: Ipv6Addr,
        prefix_len: u8,
        next_hop: Option<Ipv6Addr>,
        egress_ifindex: i32,
        entry: MplsImpositionEntry,
    ) {
        if prefix_len > 128
            || entry.out_labels.is_empty()
            || entry.out_labels.len() > MPLS_MAX_STACK_DEPTH
            || entry.out_labels.iter().any(|&l| !is_valid_wire_label(l))
        {
            return;
        }
        self.has_explicit_config = true;
        let mask = if prefix_len == 0 {
            0u128
        } else {
            !0u128 << (128 - prefix_len)
        };
        let net = u128::from(prefix) & mask;
        self.imposition_v6
            .entry(routing_domain)
            .or_default()
            .push(MplsImpositionV6 {
                net,
                mask,
                prefix_len,
                next_hop,
                egress_ifindex,
                entry,
            });
    }

    pub(crate) fn build(mut self) -> MplsLfib {
        if !self.has_explicit_config {
            return MplsLfib {
                stats: self.stats,
                static_base: self.static_base,
                ..MplsLfib::empty()
            };
        }
        self.ensure_chunks();
        self.enabled_interfaces.sort();
        self.label_meta.sort_by_key(|m| (m.in_label, m.bos as u8));
        // Sort imposition tables longest-prefix-first (and most-specific nexthop/ifindex first).
        for rules in self.imposition_v4.values_mut() {
            rules.sort_by(|a, b| {
                b.prefix_len
                    .cmp(&a.prefix_len)
                    .then_with(|| b.next_hop.is_some().cmp(&a.next_hop.is_some()))
                    .then_with(|| (b.egress_ifindex > 0).cmp(&(a.egress_ifindex > 0)))
            });
        }
        for rules in self.imposition_v6.values_mut() {
            rules.sort_by(|a, b| {
                b.prefix_len
                    .cmp(&a.prefix_len)
                    .then_with(|| b.next_hop.is_some().cmp(&a.next_hop.is_some()))
                    .then_with(|| (b.egress_ifindex > 0).cmp(&(a.egress_ifindex > 0)))
            });
        }
        let has_imposition = !self.imposition_v4.is_empty() || !self.imposition_v6.is_empty();
        MplsLfib {
            has_mpls: true,
            has_imposition,
            enabled_ifindexes: self.enabled_ifindexes,
            enabled_interfaces: self.enabled_interfaces,
            chunks: self.chunks,
            entries: self.entries,
            imposition_v4: self.imposition_v4,
            imposition_v6: self.imposition_v6,
            label_meta: self.label_meta,
            stats: self.stats,
            static_base: self.static_base,
        }
    }
}

/// Computes total weight across WCMP nexthops (each weight >= 1).
pub(crate) fn compute_total_weight(paths: &[MplsNexthop]) -> u32 {
    paths
        .iter()
        .map(|p| u32::from(p.weight.max(1)))
        .fold(0u32, |acc, w| acc.saturating_add(w))
}
