//! Dynamic Port Block Allocation (PBA, RFC 6888), per-subscriber quotas,
//! port-overloading-factor enforcement (with per-remote 5-tuple collision
//! prevention), non-blocking sharded RFC 8158 attribution logging, and HA
//! hitless block lease replication (#19581).
//!
//! # Architecture & HPC Invariants
//! - Subscriber state is partitioned across `PBA_SHARDS` (64) cache-line-aligned
//!   (`#[repr(align(64))]`) shards indexed by `mix64(subscriber_ip, routing_scope)`
//!   so independent subscribers never contend on a global mutex on the fast path.
//! - Pool addresses are pre-stored once as `Arc<[IpAddr]>` with an O(1)
//!   `ip_to_index: FxHashMap<IpAddr, usize>` map (zero per-flow `Vec` allocs).
//! - All `addr_index` values are **absolute** pool indices across both IPv4 and
//!   IPv6 families; per-family allocation slices via `[family_offset..family_offset+family_len]`.
//! - No external callback (e.g. `excluded` closure) and no `PortAllocatorLiveState`
//!   or `LiveFlowShard` lock is ever acquired while holding a `PbaSubscriberShard`
//!   or `PbaAddrGrid` mutex (#19244 lock-order invariant).
//! - Hot atomic telemetry counters are isolated on distinct 64-byte cache lines
//!   (`CacheAlignedAtomicU64`) to eliminate false sharing across worker cores.
//! - Port occupancy bits remain authoritative in `AddressOccupancy`, and
//!   `is_port_owned_by_other_subscriber` provides bidirectional `#19582` PCP
//!   coexistence so neither PBA nor PCP can ever invade the other's ports.

pub(crate) use super::natlog::{CacheAlignedAtomicU64, NatLogEvent, NatLogKind, NatLogRing};
use super::occupancy::{AddressOccupancy, pat_mix};
use rustc_hash::{FxHashMap, FxHashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

/// Number of cache-line-aligned subscriber shards (power of 2).
pub(crate) const PBA_SHARDS: usize = 64;
/// Hard ceiling on per-subscriber block slots to bound inline scan cost.
pub(crate) const PBA_MAX_BLOCKS_CAP: usize = 1024;
/// Default PBA block size (RFC 6888 / Junos default).
pub(crate) const PBA_DEFAULT_BLOCK_SIZE: u16 = 64;
/// Default per-subscriber block cap.
pub(crate) const PBA_DEFAULT_MAX_BLOCKS: u16 = 8;
/// Default post-release hold-down quarantine (120s).
pub(crate) const PBA_DEFAULT_HOLD_DOWN_NS: u64 = 120 * 1_000_000_000;

/// PBA block lease state on the HA sync wire.
pub(crate) const PBA_STATE_ACTIVE: u8 = 1;
pub(crate) const PBA_STATE_HOLD_DOWN: u8 = 2;

/// Remote endpoint 3-tuple tracked per overloaded external port so two flows
/// from the same subscriber to the SAME `(protocol, dst_ip, dst_port)` never
/// collide on the same `(external_ip, external_port)` (C2).
pub(crate) type RemoteEndpoint = (u8, IpAddr, u16);

/// Static configuration of PBA and per-subscriber quotas on one `PortAllocator`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PbaConfig {
    /// Ports per dynamically allocated block. `0` = PBA disabled.
    pub(crate) block_size: u16,
    /// Maximum concurrent blocks per subscriber (effective when `block_size > 0`).
    pub(crate) max_blocks_per_host: u16,
    /// Optional active/idle block recycling timeout in nanoseconds (`0` = immediate
    /// hold-down on last port release).
    pub(crate) active_block_timeout_ns: u64,
    /// Quarantine hold-down duration before reassigning a released block to
    /// another subscriber.
    pub(crate) block_hold_down_ns: u64,
    /// Enforced `port-overloading-factor` (`0` = unset/default, `1..=32` = max
    /// concurrent distinct remote destinations sharing one external port).
    pub(crate) port_overloading_factor: u16,
}

impl PbaConfig {
    #[inline]
    pub(crate) fn enabled(&self) -> bool {
        self.block_size > 0
    }

    #[inline]
    pub(crate) fn effective_max_blocks(&self) -> usize {
        let cap = if self.max_blocks_per_host == 0 {
            PBA_DEFAULT_MAX_BLOCKS as usize
        } else {
            self.max_blocks_per_host as usize
        };
        cap.clamp(1, PBA_MAX_BLOCKS_CAP)
    }

    #[inline]
    pub(crate) fn effective_overload_factor(&self) -> u16 {
        self.port_overloading_factor
    }
}

/// Subscriber identity within a routing domain.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PbaSubscriberKey {
    pub(crate) ip: IpAddr,
    pub(crate) routing_scope: u32,
}

impl PbaSubscriberKey {
    #[inline]
    pub(crate) fn shard_hash(&self) -> u64 {
        let ip_bits = match self.ip {
            IpAddr::V4(v4) => u64::from(u32::from(v4)),
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                (n as u64) ^ ((n >> 64) as u64).rotate_left(17)
            }
        };
        pat_mix(ip_bits ^ (u64::from(self.routing_scope).wrapping_mul(0x9e37_79b9_7f4a_7c15)))
    }

    #[inline]
    pub(crate) fn shard_index(&self) -> usize {
        (self.shard_hash() as usize) & (PBA_SHARDS - 1)
    }
}

/// Lock-free range occupancy check used by dynamic PBA block assignment
/// (#19581) so a newly claimed block never overlaps an already-occupied port
/// (such as an `#19582` PCP pin or HA-synced lease).
#[inline]
fn any_occupied_in_range(occ: &AddressOccupancy, lo_port: u16, hi_port: u16) -> bool {
    if hi_port < lo_port {
        return false;
    }
    let Some(start) = occ.offset_of(lo_port) else {
        return false;
    };
    let end = match occ.offset_of(hi_port) {
        Some(e) => e,
        None => (occ.words.len() as u32).saturating_mul(64).saturating_sub(1),
    };
    if start > end {
        return false;
    }
    let w_start = (start / 64) as usize;
    let w_end = ((end / 64) as usize).min(occ.words.len().saturating_sub(1));
    for w in w_start..=w_end {
        let mut word = occ.words[w].load(Ordering::Acquire);
        if w == w_start {
            let b = start % 64;
            if b > 0 {
                word &= !((1u64 << b) - 1);
            }
        }
        if w == w_end {
            let b = end % 64;
            if b < 63 {
                word &= (1u64 << (b + 1)) - 1;
            }
        }
        if word != 0 {
            return true;
        }
    }
    false
}

/// One contiguous port block owned by (or in hold-down for) a subscriber.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PbaBlock {
    /// Absolute pool address index into `PbaEngine::pool_ips` and `grids`.
    pub(crate) addr_index: usize,
    pub(crate) block_idx: usize,
    pub(crate) external_ip: IpAddr,
    pub(crate) port_low: u16,
    pub(crate) port_high: u16,
    pub(crate) generation: u64,
    pub(crate) active_ports: u32,
    pub(crate) last_active_ns: u64,
    pub(crate) hold_down_until_ns: u64,
    pub(crate) state: u8,
    /// True if installed via HA sync import rather than locally minted.
    pub(crate) imported: bool,
}

impl PbaBlock {
    #[inline]
    pub(crate) fn contains_port(&self, port: u16) -> bool {
        port >= self.port_low && port <= self.port_high
    }
}

/// Per-subscriber state stored inside one `PbaSubscriberShard`.
#[derive(Clone, Debug, Default)]
pub(crate) struct PbaSubscriberState {
    pub(crate) blocks: Vec<PbaBlock>,
    /// Active overloaded port endpoints `(abs_addr_index, port) -> active remotes`.
    /// Length is bounded by `port_overloading_factor` (<= 32) and enforces
    /// distinct remote 3-tuples `(proto, dst_ip, dst_port)` per shared port.
    pub(crate) overloaded_ports: FxHashMap<(usize, u16), Vec<RemoteEndpoint>>,
    /// Active flows across all ports for this subscriber.
    pub(crate) active_flows: u32,
    /// Last second a quota-exceeded event was logged for this subscriber (1/s rate limit).
    pub(crate) last_quota_log_sec: u64,
}

impl PbaSubscriberState {
    #[inline]
    fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.overloaded_ports.is_empty() && self.active_flows == 0
    }
}

/// One cache-line-aligned subscriber shard.
#[derive(Debug)]
#[repr(align(64))]
pub(crate) struct PbaSubscriberShard {
    pub(crate) subscribers: Mutex<FxHashMap<PbaSubscriberKey, PbaSubscriberState>>,
}

const _: () = assert!(std::mem::align_of::<PbaSubscriberShard>() == 64);

impl PbaSubscriberShard {
    fn new() -> Self {
        Self {
            subscribers: Mutex::new(FxHashMap::default()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GridSlotState {
    Free,
    Owned(PbaSubscriberKey),
    HoldDown {
        prev_owner: PbaSubscriberKey,
        until_ns: u64,
    },
}

#[derive(Clone, Copy, Debug)]
struct PbaGridSlot {
    state: GridSlotState,
    generation: u64,
}

#[derive(Debug)]
struct PbaAddrGridInner {
    slots: Vec<PbaGridSlot>,
    cursor: usize,
    owned_count: usize,
    quarantined_count: usize,
}

/// Per-pool-address block grid (locked only when allocating/releasing/sweeping a block,
/// never on per-packet port allocation inside an already-owned block).
#[derive(Debug)]
#[repr(align(64))]
pub(super) struct PbaAddrGrid {
    port_low: u16,
    block_size: u16,
    inner: Mutex<PbaAddrGridInner>,
}

const _: () = assert!(std::mem::align_of::<PbaAddrGrid>() == 64);

impl PbaAddrGrid {
    fn new(port_low: u16, port_high: u16, block_size: u16) -> Self {
        let num_blocks = if block_size == 0 || port_high < port_low {
            0
        } else {
            ((u32::from(port_high) - u32::from(port_low) + 1) / u32::from(block_size)) as usize
        };
        let slots = vec![
            PbaGridSlot {
                state: GridSlotState::Free,
                generation: 0,
            };
            num_blocks
        ];
        Self {
            port_low,
            block_size,
            inner: Mutex::new(PbaAddrGridInner {
                slots,
                cursor: 0,
                owned_count: 0,
                quarantined_count: 0,
            }),
        }
    }

    #[inline]
    fn block_range(&self, block_idx: usize) -> (u16, u16) {
        let lo = self.port_low + (block_idx as u16).saturating_mul(self.block_size);
        let hi = lo.saturating_add(self.block_size.saturating_sub(1));
        (lo, hi)
    }

    fn block_index_for_port(&self, port: u16) -> Option<usize> {
        if self.block_size == 0 || port < self.port_low {
            return None;
        }
        Some(((u32::from(port) - u32::from(self.port_low)) / u32::from(self.block_size)) as usize)
    }

    fn block_index_for_range(&self, port_low: u16, port_high: u16) -> Option<usize> {
        if self.block_size == 0 || port_low < self.port_low || port_high < port_low {
            return None;
        }
        let span = u32::from(port_high) - u32::from(port_low) + 1;
        if span != u32::from(self.block_size) {
            return None;
        }
        let offset = u32::from(port_low) - u32::from(self.port_low);
        if !offset.is_multiple_of(u32::from(self.block_size)) {
            return None;
        }
        Some((offset / u32::from(self.block_size)) as usize)
    }

    /// Bidirectional `#19582` PCP coexistence check: returns `true` iff `port`
    /// lies inside a block currently owned or actively quarantined for a
    /// subscriber other than `requester`.
    fn is_port_owned_by_other(
        &self,
        port: u16,
        requester: Option<PbaSubscriberKey>,
        now_ns: u64,
    ) -> bool {
        let Some(idx) = self.block_index_for_port(port) else {
            return false;
        };
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(slot) = g.slots.get(idx) else {
            return false;
        };
        match slot.state {
            GridSlotState::Free => false,
            GridSlotState::Owned(owner) => Some(owner) != requester,
            GridSlotState::HoldDown {
                prev_owner,
                until_ns,
            } => now_ns < until_ns && Some(prev_owner) != requester,
        }
    }

    /// Claim one free (or expired hold-down) block slot that has zero occupied
    /// ports in `occupancy` (preserving coexistence with `#19582` PCP pins).
    fn claim_block(
        &self,
        owner: PbaSubscriberKey,
        occupancy: &AddressOccupancy,
        now_ns: u64,
        next_gen: &CacheAlignedAtomicU64,
    ) -> Option<(usize, u16, u16, u64, Option<(PbaSubscriberKey, u16, u16)>)> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let n = g.slots.len();
        if n == 0 {
            return None;
        }
        let start = g.cursor % n;
        for off in 0..n {
            let idx = (start + off) % n;
            let (lo, hi) = self.block_range(idx);
            let expired_prev = match g.slots[idx].state {
                GridSlotState::Free => None,
                GridSlotState::Owned(_) => continue,
                GridSlotState::HoldDown {
                    prev_owner,
                    until_ns,
                } => {
                    if prev_owner != owner && now_ns < until_ns {
                        continue;
                    }
                    Some(prev_owner)
                }
            };
            if any_occupied_in_range(occupancy, lo, hi) {
                continue;
            }
            let blk_gen = next_gen.fetch_add(1, Ordering::Relaxed) + 1;
            let freed_event = if let Some(prev) = expired_prev {
                g.quarantined_count = g.quarantined_count.saturating_sub(1);
                if prev != owner {
                    Some((prev, lo, hi))
                } else {
                    None
                }
            } else {
                None
            };
            g.slots[idx] = PbaGridSlot {
                state: GridSlotState::Owned(owner),
                generation: blk_gen,
            };
            g.owned_count += 1;
            g.cursor = (idx + 1) % n;
            return Some((idx, lo, hi, blk_gen, freed_event));
        }
        None
    }

    fn transition_to_hold_down(
        &self,
        block_idx: usize,
        owner: PbaSubscriberKey,
        hold_down_ns: u64,
        now_ns: u64,
        next_gen: &CacheAlignedAtomicU64,
    ) -> Option<(u64, bool)> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if block_idx >= g.slots.len() || g.slots[block_idx].state != GridSlotState::Owned(owner) {
            return None;
        }
        let blk_gen = next_gen.fetch_add(1, Ordering::Relaxed) + 1;
        g.owned_count = g.owned_count.saturating_sub(1);
        if hold_down_ns == 0 {
            g.slots[block_idx].state = GridSlotState::Free;
            g.slots[block_idx].generation = blk_gen;
            Some((blk_gen, true))
        } else {
            g.slots[block_idx].state = GridSlotState::HoldDown {
                prev_owner: owner,
                until_ns: now_ns.saturating_add(hold_down_ns),
            };
            g.slots[block_idx].generation = blk_gen;
            g.quarantined_count += 1;
            Some((blk_gen, false))
        }
    }

    fn reclaim_hold_down(&self, block_idx: usize, owner: PbaSubscriberKey) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if block_idx >= g.slots.len() {
            return false;
        }
        match g.slots[block_idx].state {
            GridSlotState::HoldDown { prev_owner, .. } if prev_owner == owner => {
                g.slots[block_idx].state = GridSlotState::Owned(owner);
                g.quarantined_count = g.quarantined_count.saturating_sub(1);
                g.owned_count += 1;
                true
            }
            _ => false,
        }
    }

    fn release_expired_hold_down(
        &self,
        now_ns: u64,
        next_gen: &CacheAlignedAtomicU64,
    ) -> Vec<(PbaSubscriberKey, usize, u16, u16)> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut freed = Vec::new();
        for idx in 0..g.slots.len() {
            if let GridSlotState::HoldDown {
                prev_owner,
                until_ns,
            } = g.slots[idx].state
            {
                if now_ns >= until_ns {
                    let blk_gen = next_gen.fetch_add(1, Ordering::Relaxed) + 1;
                    g.slots[idx] = PbaGridSlot {
                        state: GridSlotState::Free,
                        generation: blk_gen,
                    };
                    g.quarantined_count = g.quarantined_count.saturating_sub(1);
                    let (lo, hi) = self.block_range(idx);
                    freed.push((prev_owner, idx, lo, hi));
                }
            }
        }
        freed
    }

    /// Import a replicated slot. Enforces strict generation ordering (`generation >
    /// slot.generation`, or `generation == slot.generation` only for same-owner
    /// refresh). Returns `Ok(Some(displaced_owner))` if another subscriber's
    /// shard must have `(addr_index, block_idx)` pruned to avoid duplicate ownership.
    fn import_slot(
        &self,
        block_idx: usize,
        owner: PbaSubscriberKey,
        generation: u64,
        state: u8,
        hold_down_until_ns: u64,
    ) -> Result<Option<PbaSubscriberKey>, ()> {
        if generation == 0 || (state != PBA_STATE_ACTIVE && state != PBA_STATE_HOLD_DOWN) {
            return Err(());
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if block_idx >= g.slots.len() {
            return Err(());
        }
        let cur = g.slots[block_idx];
        let cur_owner = match cur.state {
            GridSlotState::Free => None,
            GridSlotState::Owned(o) => Some(o),
            GridSlotState::HoldDown { prev_owner, .. } => Some(prev_owner),
        };
        if generation < cur.generation {
            return Err(());
        }
        if generation == cur.generation && cur_owner.is_some_and(|o| o != owner) {
            return Err(());
        }
        let displaced = match cur.state {
            GridSlotState::Owned(o) => {
                g.owned_count = g.owned_count.saturating_sub(1);
                if o != owner { Some(o) } else { None }
            }
            GridSlotState::HoldDown { prev_owner, .. } => {
                g.quarantined_count = g.quarantined_count.saturating_sub(1);
                if prev_owner != owner {
                    Some(prev_owner)
                } else {
                    None
                }
            }
            GridSlotState::Free => None,
        };
        g.slots[block_idx].generation = generation;
        if state == PBA_STATE_HOLD_DOWN {
            g.slots[block_idx].state = GridSlotState::HoldDown {
                prev_owner: owner,
                until_ns: hold_down_until_ns,
            };
            g.quarantined_count += 1;
        } else {
            g.slots[block_idx].state = GridSlotState::Owned(owner);
            g.owned_count += 1;
        }
        Ok(displaced)
    }

    /// Clear a slot directly to `Free` (used when replacing/pruning imported
    /// state on full-set empty sync flush).
    fn clear_imported_slot(&self, block_idx: usize, expected_owner: PbaSubscriberKey) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if block_idx >= g.slots.len() {
            return false;
        }
        match g.slots[block_idx].state {
            GridSlotState::Owned(o) if o == expected_owner => {
                g.owned_count = g.owned_count.saturating_sub(1);
                g.slots[block_idx].state = GridSlotState::Free;
                true
            }
            GridSlotState::HoldDown { prev_owner, .. } if prev_owner == expected_owner => {
                g.quarantined_count = g.quarantined_count.saturating_sub(1);
                g.slots[block_idx].state = GridSlotState::Free;
                true
            }
            _ => false,
        }
    }
}

/// Structured object identity for a NAT consistency audit finding so two-pass
/// reconciliation correlates the exact affected pool aggregate, PBA grid slot,
/// or subscriber block rather than only `(check, pool_name)` (#19844).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum NatAuditObjectKey {
    /// Pool-wide aggregate invariant (e.g. count drift or live > occupied).
    PoolAggregate,
    /// Specific PBA grid slot `(addr_index, block_idx)`.
    PbaSlot { addr_index: usize, block_idx: usize },
    /// Specific subscriber PBA block `(addr_index, block_idx, subscriber_ip, routing_scope)`.
    PbaSubscriberBlock {
        addr_index: usize,
        block_idx: usize,
        subscriber_ip: IpAddr,
        routing_scope: u32,
    },
}

/// Structured single-pass NAT consistency audit finding (#19844).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NatAuditViolation {
    pub(crate) check: String,
    pub(crate) pool_name: String,
    pub(crate) object: NatAuditObjectKey,
    pub(crate) detail: String,
}

/// HA-replicated PBA block lease record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PbaBlockSyncRecord {
    pub(crate) subscriber_ip: IpAddr,
    pub(crate) routing_scope: u32,
    pub(crate) external_ip: IpAddr,
    pub(crate) port_low: u16,
    pub(crate) port_high: u16,
    pub(crate) generation: u64,
    pub(crate) remaining_active_ns: u64,
    pub(crate) remaining_hold_down_ns: u64,
    pub(crate) state: u8,
}

/// Outcome of a PBA / quota allocation attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PbaAllocOutcome {
    /// Allocated `(abs_addr_index, port, overloaded)` where `overloaded == true`
    /// means the port bit was already set and shared under `port_overloading_factor`.
    Allocated {
        addr_index: usize,
        port: u16,
        overloaded: bool,
    },
    /// Subscriber hit `maximum-blocks-per-host` or `port-overloading-factor` cap.
    QuotaExceeded,
    /// Pool block grid is exhausted across all addresses in the address family.
    GridExhausted,
}

/// Snapshot of PBA, quota, hairpin, and attribution log metrics for one pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PbaMetricsSnapshot {
    pub(crate) pba_enabled: bool,
    pub(crate) pba_block_size: u16,
    pub(crate) pba_active_blocks: u64,
    pub(crate) pba_quarantined_blocks: u64,
    pub(crate) pba_subscribers: u64,
    pub(crate) pba_block_allocs_total: u64,
    pub(crate) pba_block_frees_total: u64,
    pub(crate) pba_grid_exhaustions_total: u64,
    pub(crate) subscriber_quota_hits_total: u64,
    pub(crate) hairpin_hits_total: u64,
    pub(crate) natlog_events_emitted_total: u64,
    pub(crate) natlog_events_dropped_total: u64,
}

/// Sharded dynamic PBA + per-subscriber quota + attribution log engine attached
/// to one `PortAllocator`.
#[derive(Debug)]
pub(crate) struct PbaEngine {
    config: PbaConfig,
    /// Pre-built absolute pool IP table (v4 followed by v6), zero per-flow allocs.
    pool_ips: Arc<[IpAddr]>,
    /// Pre-built O(1) IP -> absolute pool address index map.
    ip_to_index: FxHashMap<IpAddr, usize>,
    grids: Vec<PbaAddrGrid>,
    shards: Box<[PbaSubscriberShard; PBA_SHARDS]>,
    log_ring: NatLogRing,
    next_generation: CacheAlignedAtomicU64,
    block_allocs_total: CacheAlignedAtomicU64,
    block_frees_total: CacheAlignedAtomicU64,
    grid_exhaustions_total: CacheAlignedAtomicU64,
    subscriber_quota_hits_total: CacheAlignedAtomicU64,
    hairpin_hits_total: CacheAlignedAtomicU64,
}

impl PbaEngine {
    pub(crate) fn new(
        pool_ips: Arc<[IpAddr]>,
        port_low: u16,
        port_high: u16,
        config: PbaConfig,
    ) -> Self {
        let mut ip_to_index = FxHashMap::with_capacity_and_hasher(pool_ips.len(), Default::default());
        for (idx, &ip) in pool_ips.iter().enumerate() {
            ip_to_index.entry(ip).or_insert(idx);
        }
        let grids = if config.enabled() {
            (0..pool_ips.len())
                .map(|_| PbaAddrGrid::new(port_low, port_high, config.block_size))
                .collect()
        } else {
            Vec::new()
        };
        let shards: Vec<PbaSubscriberShard> = (0..PBA_SHARDS)
            .map(|_| PbaSubscriberShard::new())
            .collect();
        let boxed: Box<[PbaSubscriberShard; PBA_SHARDS]> = shards
            .into_boxed_slice()
            .try_into()
            .expect("PBA_SHARDS length mismatch");
        Self {
            config,
            pool_ips,
            ip_to_index,
            grids,
            shards: boxed,
            log_ring: NatLogRing::new(),
            next_generation: CacheAlignedAtomicU64::new(0),
            block_allocs_total: CacheAlignedAtomicU64::new(0),
            block_frees_total: CacheAlignedAtomicU64::new(0),
            grid_exhaustions_total: CacheAlignedAtomicU64::new(0),
            subscriber_quota_hits_total: CacheAlignedAtomicU64::new(0),
            hairpin_hits_total: CacheAlignedAtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn config(&self) -> PbaConfig {
        self.config
    }

    #[inline]
    pub(crate) fn is_enabled(&self) -> bool {
        self.config.enabled()
    }

    #[inline]
    pub(crate) fn pool_ips(&self) -> &[IpAddr] {
        &self.pool_ips
    }

    #[inline]
    pub(crate) fn index_of_ip(&self, ip: IpAddr) -> Option<usize> {
        self.ip_to_index.get(&ip).copied()
    }

    #[inline]
    pub(crate) fn record_hairpin_hit(&self) {
        self.hairpin_hits_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Bidirectional `#19582` PCP coexistence guard: true if `(abs_addr_index,
    /// port)` belongs to another subscriber's active or quarantined PBA block.
    #[inline]
    pub(crate) fn is_port_owned_by_other_subscriber(
        &self,
        addr_index: usize,
        port: u16,
        requester: Option<PbaSubscriberKey>,
        now_ns: u64,
    ) -> bool {
        if !self.config.enabled() {
            return false;
        }
        let Some(grid) = self.grids.get(addr_index) else {
            return false;
        };
        grid.is_port_owned_by_other(port, requester, now_ns)
    }

    /// Allocate one `(abs_addr_index, port)` for `sub_key` inside the family
    /// slice `[family_offset .. family_offset + family_len]`.
    ///
    /// Never calls any external exclusion callback while holding shard or grid
    /// locks (#19244): callers evaluate `excluded(ext_ip, port)` AFTER this
    /// returns and pass any rejected `(abs_addr_index, port)` pairs via
    /// `rejected` on retry.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn allocate_pba_port(
        &self,
        sub_key: PbaSubscriberKey,
        family_offset: usize,
        family_len: usize,
        occupancy: &[AddressOccupancy],
        address_persistent: bool,
        preferred_port: Option<u16>,
        remote: RemoteEndpoint,
        seed: u64,
        now_ns: u64,
        rejected: &FxHashSet<(usize, u16)>,
    ) -> PbaAllocOutcome {
        let family_end = family_offset.saturating_add(family_len);
        if !self.config.enabled()
            || family_len == 0
            || family_end > self.pool_ips.len()
            || family_end > self.grids.len()
            || family_end > occupancy.len()
        {
            return PbaAllocOutcome::GridExhausted;
        }
        let mut pending_logs: Vec<NatLogEvent> = Vec::new();
        let mut rate_limited_exhaust: Option<NatLogEvent> = None;
        let mut stolen_prev: Option<(PbaSubscriberKey, usize, usize)> = None;

        let outcome = {
            let shard = &self.shards[sub_key.shard_index()];
            let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let mut created_entry = false;
            if !subs.contains_key(&sub_key) {
                subs.insert(sub_key, PbaSubscriberState::default());
                created_entry = true;
            }
            let sub = subs.get_mut(&sub_key).expect("subscriber entry inserted");

            // 1. Try port preservation inside an already-active block in this family.
            let mut allocated: Option<PbaAllocOutcome> = None;
            if let Some(pref) = preferred_port {
                for blk in &mut sub.blocks {
                    if blk.state != PBA_STATE_ACTIVE
                        || blk.addr_index < family_offset
                        || blk.addr_index >= family_end
                        || !blk.contains_port(pref)
                        || rejected.contains(&(blk.addr_index, pref))
                    {
                        continue;
                    }
                    if occupancy[blk.addr_index].reserve(pref) {
                        blk.active_ports = blk.active_ports.saturating_add(1);
                        blk.last_active_ns = now_ns;
                        blk.imported = false;
                        sub.overloaded_ports
                            .entry((blk.addr_index, pref))
                            .or_default()
                            .push(remote);
                        sub.active_flows = sub.active_flows.saturating_add(1);
                        allocated = Some(PbaAllocOutcome::Allocated {
                            addr_index: blk.addr_index,
                            port: pref,
                            overloaded: false,
                        });
                        break;
                    }
                }
            }

            // 2. Try claiming a fresh port inside any currently active owned block in this family.
            if allocated.is_none() {
                for blk in &mut sub.blocks {
                    if blk.state != PBA_STATE_ACTIVE
                        || blk.addr_index < family_offset
                        || blk.addr_index >= family_end
                    {
                        continue;
                    }
                    if let Some(port) = claim_free_in_block(
                        &occupancy[blk.addr_index],
                        blk.addr_index,
                        blk.port_low,
                        blk.port_high,
                        seed,
                        rejected,
                    ) {
                        blk.active_ports = blk.active_ports.saturating_add(1);
                        blk.last_active_ns = now_ns;
                        blk.imported = false;
                        sub.overloaded_ports
                            .entry((blk.addr_index, port))
                            .or_default()
                            .push(remote);
                        sub.active_flows = sub.active_flows.saturating_add(1);
                        allocated = Some(PbaAllocOutcome::Allocated {
                            addr_index: blk.addr_index,
                            port,
                            overloaded: false,
                        });
                        break;
                    }
                }
            }

            // 3. If port-overloading-factor > 1, reuse an already-owned port in
            //    this subscriber's active block for a DISTINCT remote 3-tuple (C2).
            let factor = self.config.effective_overload_factor() as usize;
            if allocated.is_none() && factor > 1 {
                for blk in &mut sub.blocks {
                    if blk.state != PBA_STATE_ACTIVE
                        || blk.addr_index < family_offset
                        || blk.addr_index >= family_end
                    {
                        continue;
                    }
                    let candidate = sub
                        .overloaded_ports
                        .iter()
                        .find(|&(&(ai, p), remotes)| {
                            ai == blk.addr_index
                                && blk.contains_port(p)
                                && !remotes.is_empty()
                                && remotes.len() < factor
                                && !remotes.contains(&remote)
                                && !rejected.contains(&(ai, p))
                        })
                        .map(|(&(_, p), _)| p);
                    if let Some(port) = candidate {
                        if let Some(remotes) = sub.overloaded_ports.get_mut(&(blk.addr_index, port))
                        {
                            remotes.push(remote);
                        }
                        blk.last_active_ns = now_ns;
                        blk.imported = false;
                        sub.active_flows = sub.active_flows.saturating_add(1);
                        allocated = Some(PbaAllocOutcome::Allocated {
                            addr_index: blk.addr_index,
                            port,
                            overloaded: true,
                        });
                        break;
                    }
                }
            }

            // 4. All active blocks are full: try reclaiming AT MOST ONE own
            //    hold-down block in this family (only if under `max_blocks`,
            //    and only after confirming a free port exists so we never
            //    strand an empty active block or reclaim multiple blocks).
            let max_blocks = self.config.effective_max_blocks();
            let active_blocks_now = sub
                .blocks
                .iter()
                .filter(|b| b.state == PBA_STATE_ACTIVE)
                .count();
            if allocated.is_none() && active_blocks_now < max_blocks {
                let mut stale_indices = Vec::new();
                for (i, blk) in sub.blocks.iter_mut().enumerate() {
                    if blk.state != PBA_STATE_HOLD_DOWN
                        || blk.addr_index < family_offset
                        || blk.addr_index >= family_end
                    {
                        continue;
                    }
                    let Some(port) = claim_free_in_block(
                        &occupancy[blk.addr_index],
                        blk.addr_index,
                        blk.port_low,
                        blk.port_high,
                        seed,
                        rejected,
                    ) else {
                        continue;
                    };
                    if self.grids[blk.addr_index].reclaim_hold_down(blk.block_idx, sub_key) {
                        blk.state = PBA_STATE_ACTIVE;
                        blk.hold_down_until_ns = 0;
                        blk.last_active_ns = now_ns;
                        blk.imported = false;
                        blk.active_ports = blk.active_ports.saturating_add(1);
                        sub.overloaded_ports
                            .entry((blk.addr_index, port))
                            .or_default()
                            .push(remote);
                        sub.active_flows = sub.active_flows.saturating_add(1);
                        allocated = Some(PbaAllocOutcome::Allocated {
                            addr_index: blk.addr_index,
                            port,
                            overloaded: false,
                        });
                        break;
                    } else {
                        occupancy[blk.addr_index].free_no_recycle(port);
                        stale_indices.push(i);
                    }
                }
                for i in stale_indices.into_iter().rev() {
                    sub.blocks.swap_remove(i);
                }
            }

            // 5. Expand by claiming one new block from the per-address grid if
            //    under `maximum-blocks-per-host`.
            let outcome = if let Some(ok) = allocated {
                ok
            } else {
                let active_blocks = sub
                    .blocks
                    .iter()
                    .filter(|b| b.state == PBA_STATE_ACTIVE)
                    .count();
                if active_blocks >= max_blocks {
                    self.subscriber_quota_hits_total
                        .fetch_add(1, Ordering::Relaxed);
                    let now_sec = now_ns / 1_000_000_000;
                    if sub.last_quota_log_sec != now_sec {
                        sub.last_quota_log_sec = now_sec;
                        let ext_ip = sub
                            .blocks
                            .first()
                            .map(|b| b.external_ip)
                            .unwrap_or(self.pool_ips[family_offset]);
                        pending_logs.push(NatLogEvent::new(
                            NatLogKind::QuotaExceeded,
                            sub_key.ip,
                            ext_ip,
                            sub_key.routing_scope,
                            0,
                            0,
                            max_blocks as u32,
                            now_ns,
                        ));
                    }
                    PbaAllocOutcome::QuotaExceeded
                } else {
                    // Preferred address: subscriber's existing address in this
                    // family if present, else hash-partitioned primary address.
                    // When `address_persistent` is true, restrict to 1 address.
                    let existing_rel = sub
                        .blocks
                        .iter()
                        .find(|b| b.addr_index >= family_offset && b.addr_index < family_end)
                        .map(|b| b.addr_index - family_offset);
                    let start_rel = existing_rel
                        .unwrap_or_else(|| (sub_key.shard_hash() as usize) % family_len);
                    let attempts = if address_persistent { 1 } else { family_len };
                    let mut claimed = None;
                    for off in 0..attempts {
                        let ai = family_offset + ((start_rel + off) % family_len);
                        if let Some((block_idx, lo, hi, blk_gen, expired_prev)) =
                            self.grids[ai].claim_block(
                                sub_key,
                                &occupancy[ai],
                                now_ns,
                                &self.next_generation,
                            )
                        {
                            if let Some((prev_owner, plo, phi)) = expired_prev {
                                stolen_prev = Some((prev_owner, ai, block_idx));
                                self.block_frees_total.fetch_add(1, Ordering::Relaxed);
                                pending_logs.push(NatLogEvent::new(
                                    NatLogKind::BlockFree,
                                    prev_owner.ip,
                                    self.pool_ips[ai],
                                    prev_owner.routing_scope,
                                    plo,
                                    phi,
                                    0,
                                    now_ns,
                                ));
                            }
                            claimed = Some((ai, block_idx, lo, hi, blk_gen));
                            break;
                        }
                    }
                    if let Some((ai, block_idx, lo, hi, blk_gen)) = claimed {
                        let ext_ip = self.pool_ips[ai];
                        if let Some(port) =
                            claim_free_in_block(&occupancy[ai], ai, lo, hi, seed, rejected)
                        {
                            sub.blocks.push(PbaBlock {
                                addr_index: ai,
                                block_idx,
                                external_ip: ext_ip,
                                port_low: lo,
                                port_high: hi,
                                generation: blk_gen,
                                active_ports: 1,
                                last_active_ns: now_ns,
                                hold_down_until_ns: 0,
                                state: PBA_STATE_ACTIVE,
                                imported: false,
                            });
                            sub.overloaded_ports
                                .entry((ai, port))
                                .or_default()
                                .push(remote);
                            sub.active_flows = sub.active_flows.saturating_add(1);
                            self.block_allocs_total.fetch_add(1, Ordering::Relaxed);
                            pending_logs.push(NatLogEvent::new(
                                NatLogKind::BlockAlloc,
                                sub_key.ip,
                                ext_ip,
                                sub_key.routing_scope,
                                lo,
                                hi,
                                0,
                                now_ns,
                            ));
                            PbaAllocOutcome::Allocated {
                                addr_index: ai,
                                port,
                                overloaded: false,
                            }
                        } else {
                            // Unwind newly claimed block if every port was rejected.
                            let _ = self.grids[ai].transition_to_hold_down(
                                block_idx,
                                sub_key,
                                0,
                                now_ns,
                                &self.next_generation,
                            );
                            self.grid_exhaustions_total.fetch_add(1, Ordering::Relaxed);
                            PbaAllocOutcome::GridExhausted
                        }
                    } else {
                        self.grid_exhaustions_total.fetch_add(1, Ordering::Relaxed);
                        rate_limited_exhaust = Some(NatLogEvent::new(
                            NatLogKind::PoolExhausted,
                            sub_key.ip,
                            self.pool_ips[family_offset + start_rel],
                            sub_key.routing_scope,
                            0,
                            0,
                            0,
                            now_ns,
                        ));
                        PbaAllocOutcome::GridExhausted
                    }
                }
            };

            // C6: Never leave empty subscriber entries behind on refusal/exhaustion
            // (prevents unbounded HashMap OOM DoS from spoofed source IPs).
            if created_entry && sub.is_empty() {
                subs.remove(&sub_key);
            }
            outcome
        };

        // Shard lock released; prune any stolen expired hold-down block from
        // `prev_owner`'s shard without ever holding two shard locks.
        if let Some((prev_owner, ai, block_idx)) = stolen_prev {
            self.prune_subscriber_block(prev_owner, ai, block_idx, Some(PBA_STATE_HOLD_DOWN));
        }
        for ev in pending_logs {
            self.log_ring.emit(ev);
        }
        if let Some(ev) = rate_limited_exhaust {
            self.log_ring.emit_pool_exhausted_rate_limited(ev);
        }
        outcome
    }

    fn prune_subscriber_block(
        &self,
        owner: PbaSubscriberKey,
        addr_index: usize,
        block_idx: usize,
        only_state: Option<u8>,
    ) {
        let shard = &self.shards[owner.shard_index()];
        let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sub) = subs.get_mut(&owner) {
            sub.blocks.retain(|b| {
                !(b.addr_index == addr_index
                    && b.block_idx == block_idx
                    && only_state.is_none_or(|st| b.state == st))
            });
            if sub.is_empty() {
                subs.remove(&owner);
            }
        }
    }

    /// Release one flow's port reservation in PBA mode. Returns `true` iff the
    /// underlying `AddressOccupancy` port bit should be freed (last overloaded
    /// flow on that port closed).
    ///
    /// When `skip_hold_down` is `true` (generation teardown), the port refcount
    /// is decremented without transitioning surviving blocks to hold-down at
    /// `now_ns = 0`. When `active_block_timeout_ns > 0`, an idle block remains
    /// `ACTIVE` until `sweep_expired` observes the idle timeout elapse (C7).
    pub(crate) fn release_pba_port(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
        now_ns: u64,
        skip_hold_down: bool,
    ) -> bool {
        if !self.config.enabled() {
            return true;
        }
        let mut pending_logs: Vec<NatLogEvent> = Vec::new();
        let should_free = {
            let shard = &self.shards[sub_key.shard_index()];
            let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let Some(sub) = subs.get_mut(&sub_key) else {
                return true;
            };
            sub.active_flows = sub.active_flows.saturating_sub(1);
            let free_bit = if let Some(remotes) = sub.overloaded_ports.get_mut(&(addr_index, port))
            {
                if let Some(pos) = remotes.iter().position(|r| *r == remote) {
                    remotes.swap_remove(pos);
                } else {
                    let _ = remotes.pop();
                }
                if !remotes.is_empty() {
                    false
                } else {
                    sub.overloaded_ports.remove(&(addr_index, port));
                    true
                }
            } else {
                true
            };
            if free_bit {
                let mut remove_idx = None;
                for (i, blk) in sub.blocks.iter_mut().enumerate() {
                    if blk.addr_index == addr_index && blk.contains_port(port) {
                        blk.active_ports = blk.active_ports.saturating_sub(1);
                        if !skip_hold_down && now_ns > 0 {
                            blk.last_active_ns = now_ns;
                        }
                        // Only transition immediately to HoldDown when
                        // `active_block_timeout_ns == 0` and this is NOT a
                        // generation teardown.
                        if !skip_hold_down
                            && self.config.active_block_timeout_ns == 0
                            && blk.active_ports == 0
                            && blk.state == PBA_STATE_ACTIVE
                        {
                            if let Some((blk_gen, immediate_free)) = self
                                .grids
                                .get(blk.addr_index)
                                .and_then(|g| {
                                    g.transition_to_hold_down(
                                        blk.block_idx,
                                        sub_key,
                                        self.config.block_hold_down_ns,
                                        now_ns,
                                        &self.next_generation,
                                    )
                                })
                            {
                                blk.generation = blk_gen;
                                if immediate_free {
                                    self.block_frees_total.fetch_add(1, Ordering::Relaxed);
                                    pending_logs.push(NatLogEvent::new(
                                        NatLogKind::BlockFree,
                                        sub_key.ip,
                                        blk.external_ip,
                                        sub_key.routing_scope,
                                        blk.port_low,
                                        blk.port_high,
                                        0,
                                        now_ns,
                                    ));
                                    remove_idx = Some(i);
                                } else {
                                    blk.state = PBA_STATE_HOLD_DOWN;
                                    blk.hold_down_until_ns =
                                        now_ns.saturating_add(self.config.block_hold_down_ns);
                                }
                            }
                        }
                        break;
                    }
                }
                if let Some(i) = remove_idx {
                    sub.blocks.swap_remove(i);
                }
            }
            if sub.is_empty() {
                subs.remove(&sub_key);
            }
            free_bit
        };
        for ev in pending_logs {
            self.log_ring.emit(ev);
        }
        should_free
    }

    /// Reconcile an HA-synced `reserve_flow` reservation with PBA / overloaded
    /// subscriber accounting so closing 1 synced flow after failover never
    /// prematurely drops `active_ports` to 0 while sibling flows remain live (C7).
    pub(crate) fn reconcile_synced_port_reserve(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
        now_ns: u64,
    ) {
        if !self.config.enabled() && self.config.effective_overload_factor() <= 1 {
            return;
        }
        let shard = &self.shards[sub_key.shard_index()];
        let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let sub = subs.entry(sub_key).or_default();
        let remotes = sub.overloaded_ports.entry((addr_index, port)).or_default();
        let newly_active_port = remotes.is_empty();
        if !remotes.contains(&remote) {
            remotes.push(remote);
            sub.active_flows = sub.active_flows.saturating_add(1);
        }
        if self.config.enabled() && newly_active_port {
            for blk in &mut sub.blocks {
                if blk.addr_index == addr_index && blk.contains_port(port) {
                    blk.active_ports = blk.active_ports.saturating_add(1);
                    if now_ns > 0 {
                        blk.last_active_ns = now_ns;
                    }
                    if blk.state == PBA_STATE_HOLD_DOWN {
                        if let Some(grid) = self.grids.get(addr_index) {
                            if grid.reclaim_hold_down(blk.block_idx, sub_key) {
                                blk.state = PBA_STATE_ACTIVE;
                                blk.hold_down_until_ns = 0;
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    /// Non-PBA dynamic PAT `port-overloading-factor > 1` fallback: only called
    /// AFTER fresh port allocation is exhausted (C2). Enforces distinct remote
    /// 3-tuples so two flows to the same `(proto, dst_ip, dst_port)` never collide.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_allocate_overloaded_pat(
        &self,
        sub_key: PbaSubscriberKey,
        family_offset: usize,
        family_len: usize,
        remote: RemoteEndpoint,
        rejected: &FxHashSet<(usize, u16)>,
    ) -> Option<(usize, u16)> {
        let factor = self.config.effective_overload_factor() as usize;
        if self.config.enabled() || factor <= 1 || family_len == 0 {
            return None;
        }
        let family_end = family_offset.saturating_add(family_len);
        let shard = &self.shards[sub_key.shard_index()];
        let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let sub = subs.get_mut(&sub_key)?;
        let candidate = sub
            .overloaded_ports
            .iter()
            .find(|&(&(ai, p), remotes)| {
                ai >= family_offset
                    && ai < family_end
                    && !remotes.is_empty()
                    && remotes.len() < factor
                    && !remotes.contains(&remote)
                    && !rejected.contains(&(ai, p))
            })
            .map(|(&(ai, p), _)| (ai, p));
        if let Some((ai, p)) = candidate {
            if let Some(remotes) = sub.overloaded_ports.get_mut(&(ai, p)) {
                remotes.push(remote);
            }
            sub.active_flows = sub.active_flows.saturating_add(1);
            return Some((ai, p));
        }
        None
    }

    /// Record a freshly allocated non-PBA dynamic PAT port for subscriber
    /// overload tracking (`port-overloading-factor > 1`).
    pub(crate) fn record_dynamic_pat_alloc(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
    ) {
        if self.config.enabled() || self.config.effective_overload_factor() <= 1 {
            return;
        }
        let shard = &self.shards[sub_key.shard_index()];
        let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let sub = subs.entry(sub_key).or_default();
        let remotes = sub.overloaded_ports.entry((addr_index, port)).or_default();
        if !remotes.contains(&remote) {
            remotes.push(remote);
            sub.active_flows = sub.active_flows.saturating_add(1);
        }
    }

    /// Release a dynamic PAT flow reservation. Returns `true` iff the port bit
    /// should be freed in `AddressOccupancy`.
    pub(crate) fn release_dynamic_pat_port(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
    ) -> bool {
        if self.config.enabled() || self.config.effective_overload_factor() <= 1 {
            return true;
        }
        let shard = &self.shards[sub_key.shard_index()];
        let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sub) = subs.get_mut(&sub_key) else {
            return true;
        };
        sub.active_flows = sub.active_flows.saturating_sub(1);
        if let Some(remotes) = sub.overloaded_ports.get_mut(&(addr_index, port)) {
            if let Some(pos) = remotes.iter().position(|r| *r == remote) {
                remotes.swap_remove(pos);
            } else {
                let _ = remotes.pop();
            }
            if !remotes.is_empty() {
                return false;
            }
            sub.overloaded_ports.remove(&(addr_index, port));
        }
        if sub.is_empty() {
            subs.remove(&sub_key);
        }
        true
    }
}

#[path = "pba_sync.rs"]
mod sync;

#[inline]
fn claim_free_in_block(
    occ: &AddressOccupancy,
    addr_index: usize,
    lo: u16,
    hi: u16,
    seed: u64,
    rejected: &FxHashSet<(usize, u16)>,
) -> Option<u16> {
    let span = (u32::from(hi) - u32::from(lo) + 1) as usize;
    if span == 0 {
        return None;
    }
    let start = (seed as usize) % span;
    for off in 0..span {
        let port = lo + ((start + off) % span) as u16;
        if rejected.contains(&(addr_index, port)) {
            continue;
        }
        if occ.reserve(port) {
            return Some(port);
        }
    }
    None
}
