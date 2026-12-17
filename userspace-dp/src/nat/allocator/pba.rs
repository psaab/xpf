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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Number of cache-line-aligned subscriber shards (power of 2).
pub(crate) const PBA_SHARDS: usize = 64;
/// Hard ceiling on per-subscriber block slots to bound inline scan cost.
pub(crate) const PBA_MAX_BLOCKS_CAP: usize = 1024;
/// Default per-subscriber block cap.
pub(crate) const PBA_DEFAULT_MAX_BLOCKS: u16 = 8;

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
    /// Explicit local idle-expiry deadline for HA-imported blocks (#20699) so
    /// a freshly booted standby never saturates away exported elapsed age.
    /// Cleared to `None` on genuine local activity; preserved across promotion
    /// and reseed until local activity occurs.
    pub(crate) idle_deadline_ns: Option<u64>,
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

    #[inline]
    pub(crate) fn touch_activity(&mut self, now_ns: u64) {
        self.last_active_ns = now_ns;
        self.idle_deadline_ns = None;
    }

    #[inline]
    pub(crate) fn is_idle_expired(&self, now_ns: u64, active_timeout_ns: u64) -> bool {
        if active_timeout_ns == 0 {
            return false;
        }
        match self.idle_deadline_ns {
            Some(deadline) => now_ns >= deadline,
            None => now_ns.saturating_sub(self.last_active_ns) >= active_timeout_ns,
        }
    }

    #[inline]
    pub(crate) fn remaining_active_ns(&self, now_ns: u64, active_timeout_ns: u64) -> u64 {
        if active_timeout_ns == 0 {
            return 0;
        }
        match self.idle_deadline_ns {
            Some(deadline) => deadline.saturating_sub(now_ns).min(active_timeout_ns),
            None => active_timeout_ns.saturating_sub(now_ns.saturating_sub(self.last_active_ns)),
        }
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
    /// #20013: count of PBA block ports currently held by adopted PCP PEER leases.
    pub(crate) pcp_held_ports: u32,
    /// Last second a quota-exceeded event was logged for this subscriber (1/s rate limit).
    pub(crate) last_quota_log_sec: u64,
}

impl PbaSubscriberState {
    #[inline]
    fn is_empty(&self) -> bool {
        self.blocks.is_empty()
            && self.overloaded_ports.is_empty()
            && self.active_flows == 0
            && self.pcp_held_ports == 0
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

#[path = "pba_grid.rs"]
mod grid;
pub(super) use grid::{ClaimedSlotPrev, GridSlotState, MAX_HOLD_DOWN_UNTIL_NS, PbaAddrGrid};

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
        let log_ring = if config.enabled() {
            NatLogRing::new()
        } else {
            NatLogRing::empty()
        };
        Self {
            config,
            pool_ips,
            ip_to_index,
            grids,
            shards: boxed,
            log_ring,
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
                        blk.touch_activity(now_ns);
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
                        blk.touch_activity(now_ns);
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
                        blk.touch_activity(now_ns);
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
                    if let Some(blk_gen) = self.grids[blk.addr_index].reclaim_hold_down(
                        blk.block_idx,
                        sub_key,
                        &self.next_generation,
                    ) {
                        blk.generation = blk_gen;
                        blk.state = PBA_STATE_ACTIVE;
                        blk.hold_down_until_ns = 0;
                        blk.touch_activity(now_ns);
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
                    let sub_has_hold_down =
                        sub.blocks.iter().any(|b| b.state == PBA_STATE_HOLD_DOWN);
                    let mut claimed = None;
                    for off in 0..attempts {
                        let ai = family_offset + ((start_rel + off) % family_len);
                        let owner_has_hd = sub_has_hold_down
                            && sub
                                .blocks
                                .iter()
                                .any(|b| b.addr_index == ai && b.state == PBA_STATE_HOLD_DOWN);
                        if let Some((block_idx, lo, hi, blk_gen, prev_kind)) =
                            self.grids[ai].claim_block(
                                sub_key,
                                owner_has_hd,
                                &occupancy[ai],
                                now_ns,
                                &self.next_generation,
                            )
                        {
                            if let ClaimedSlotPrev::StolenExpired {
                                prev_owner,
                                lo: plo,
                                hi: phi,
                                imported: prev_imported,
                            } = prev_kind
                            {
                                // Always prune `prev_owner`'s shard even when the stolen
                                // hold-down slot was HA-imported, while gating BlockFree
                                // emission on `!prev_imported` (#20017).
                                stolen_prev = Some((prev_owner, ai, block_idx));
                                if !prev_imported {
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
                            }
                            claimed = Some((ai, block_idx, lo, hi, blk_gen, prev_kind));
                            break;
                        }
                    }
                    if let Some((ai, block_idx, lo, hi, blk_gen, prev_kind)) = claimed {
                        let ext_ip = self.pool_ips[ai];
                        if let Some(port) =
                            claim_free_in_block(&occupancy[ai], ai, lo, hi, seed, rejected)
                        {
                            let mut reused_in_place = false;
                            if prev_kind == ClaimedSlotPrev::ReclaimedOwn {
                                if let Some(existing) = sub
                                    .blocks
                                    .iter_mut()
                                    .find(|b| b.addr_index == ai && b.block_idx == block_idx)
                                {
                                    existing.generation = blk_gen;
                                    existing.active_ports = 1;
                                    existing.touch_activity(now_ns);
                                    existing.hold_down_until_ns = 0;
                                    existing.state = PBA_STATE_ACTIVE;
                                    existing.imported = false;
                                    reused_in_place = true;
                                }
                            }
                            if !reused_in_place {
                                sub.blocks.push(PbaBlock {
                                    addr_index: ai,
                                    block_idx,
                                    external_ip: ext_ip,
                                    port_low: lo,
                                    port_high: hi,
                                    generation: blk_gen,
                                    active_ports: 1,
                                    last_active_ns: now_ns,
                                    idle_deadline_ns: None,
                                    hold_down_until_ns: 0,
                                    state: PBA_STATE_ACTIVE,
                                    imported: false,
                                });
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
                            }
                            sub.overloaded_ports
                                .entry((ai, port))
                                .or_default()
                                .push(remote);
                            sub.active_flows = sub.active_flows.saturating_add(1);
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
                                false,
                                &self.next_generation,
                            );
                            if prev_kind == ClaimedSlotPrev::ReclaimedOwn {
                                sub.blocks.retain(|b| !(b.addr_index == ai && b.block_idx == block_idx));
                            }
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
            let free_bit = if let Some(remotes) = sub.overloaded_ports.get_mut(&(addr_index, port))
            {
                if let Some(pos) = remotes.iter().position(|r| *r == remote) {
                    remotes.swap_remove(pos);
                    sub.active_flows = sub.active_flows.saturating_sub(1);
                }
                if !remotes.is_empty() {
                    false
                } else {
                    sub.overloaded_ports.remove(&(addr_index, port));
                    true
                }
            } else {
                sub.active_flows = sub.active_flows.saturating_sub(1);
                true
            };
            if free_bit {
                let mut remove_idx = None;
                for (i, blk) in sub.blocks.iter_mut().enumerate() {
                    if blk.addr_index == addr_index && blk.contains_port(port) {
                        blk.active_ports = blk.active_ports.saturating_sub(1);
                        if !skip_hold_down && now_ns > 0 {
                            blk.touch_activity(now_ns);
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
                                        blk.imported,
                                        &self.next_generation,
                                    )
                                })
                            {
                                blk.generation = blk_gen;
                                if immediate_free {
                                    if !blk.imported {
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
                                    }
                                    remove_idx = Some(i);
                                } else {
                                    blk.state = PBA_STATE_HOLD_DOWN;
                                    blk.hold_down_until_ns = now_ns
                                        .saturating_add(self.config.block_hold_down_ns)
                                        .min(MAX_HOLD_DOWN_UNTIL_NS);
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
                        blk.touch_activity(now_ns);
                    }
                    if blk.state == PBA_STATE_HOLD_DOWN {
                        if let Some(grid) = self.grids.get(addr_index) {
                            if blk.imported {
                                // #20017: on standby, reactivate the imported block
                                // WITHOUT bumping `next_generation` so the primary's
                                // authoritative ACTIVE/reassigned PBA sync record is
                                // never rejected by a synthetic standby generation.
                                if grid.reactivate_imported_hold_down(blk.block_idx, sub_key) {
                                    blk.state = PBA_STATE_ACTIVE;
                                    blk.hold_down_until_ns = 0;
                                }
                            } else if let Some(blk_gen) = grid.reclaim_hold_down(
                                blk.block_idx,
                                sub_key,
                                &self.next_generation,
                            ) {
                                blk.generation = blk_gen;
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

    /// #19964: atomically claim one synced-overload slot on `(addr_index, port)`
    /// BEFORE acquiring `PortAllocatorLiveState`/`LiveFlowShard` locks, closing
    /// the check-then-act TOCTOU window under concurrent synced imports at the
    /// `port-overloading-factor` boundary.
    pub(crate) fn try_claim_synced_overload(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
    ) -> bool {
        let factor = self.config.effective_overload_factor() as usize;
        if factor <= 1 {
            return false;
        }
        let shard = &self.shards[sub_key.shard_index()];
        let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sub) = subs.get_mut(&sub_key) else {
            return false;
        };
        let Some(remotes) = sub.overloaded_ports.get_mut(&(addr_index, port)) else {
            return false;
        };
        if remotes.is_empty() || remotes.len() >= factor || remotes.contains(&remote) {
            return false;
        }
        remotes.push(remote);
        sub.active_flows = sub.active_flows.saturating_add(1);
        true
    }

    /// #19964: roll back a pre-claimed synced-overload slot when the subsequent
    /// `live` reservation returned `Conflict` or `AlreadyReserved`. Returns
    /// `true` iff removing `remote` emptied `overloaded_ports[(addr_index, port)]`
    /// (meaning all sibling flows concurrently closed and the caller should check
    /// whether the occupancy bit can now be freed).
    pub(crate) fn rollback_synced_overload(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
        now_ns: u64,
    ) -> bool {
        if self.config.enabled() {
            self.release_pba_port(sub_key, addr_index, port, remote, now_ns, false)
        } else {
            self.release_dynamic_pat_port(sub_key, addr_index, port, remote)
        }
    }

    /// #20013: convert an unshared dynamic flow on `(addr_index, port)` into a
    /// PCP-held port reference before `pin_pcp_mapping_inner` acquires `live`.
    /// Rejects (`Err(())`) if another sibling flow currently shares the port
    /// under `port-overloading-factor > 1`. Removes `(addr_index, port)` from
    /// `overloaded_ports` so no future flow can overload the PCP-pinned port,
    /// while keeping `blk.active_ports` unchanged (in PBA mode) until the PCP
    /// lease actually retires via `release_pba_pcp_hold`.
    pub(crate) fn try_convert_flow_to_pcp_hold(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
    ) -> Result<bool, ()> {
        if !self.config.enabled() && self.config.effective_overload_factor() <= 1 {
            return Ok(false);
        }
        let shard = &self.shards[sub_key.shard_index()];
        let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sub) = subs.get_mut(&sub_key) else {
            return Ok(false);
        };
        let removed_remote = if let Some(remotes) = sub.overloaded_ports.get(&(addr_index, port)) {
            if remotes.len() > 1 || (remotes.len() == 1 && remotes[0] != remote) {
                return Err(());
            }
            if remotes.len() == 1 {
                sub.overloaded_ports.remove(&(addr_index, port));
                sub.active_flows = sub.active_flows.saturating_sub(1);
                true
            } else {
                false
            }
        } else {
            false
        };
        let holds_pba_block = self.config.enabled()
            && removed_remote
            && sub
                .blocks
                .iter()
                .any(|b| b.addr_index == addr_index && b.contains_port(port));
        if holds_pba_block {
            sub.pcp_held_ports = sub.pcp_held_ports.saturating_add(1);
        } else if sub.is_empty() {
            subs.remove(&sub_key);
        }
        Ok(holds_pba_block)
    }

    /// #20013: undo `try_convert_flow_to_pcp_hold` when `live` validation fails.
    /// Only restores `remote` into `overloaded_ports` when `restore_remote` is
    /// `true` (the exact live flow is still present with `persistent_key.is_none()`);
    /// when `false` (flow vanished or changed tuple concurrently), only releases
    /// `pcp_held_ports` and prunes empty subscriber state without resurrecting
    /// a dead flow.
    pub(crate) fn rollback_pcp_hold(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
        held_pba_block: bool,
        restore_remote: bool,
    ) {
        if !self.config.enabled() && self.config.effective_overload_factor() <= 1 {
            return;
        }
        let shard = &self.shards[sub_key.shard_index()];
        let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        if restore_remote {
            let sub = subs.entry(sub_key).or_default();
            let remotes = sub.overloaded_ports.entry((addr_index, port)).or_default();
            if !remotes.contains(&remote) {
                remotes.push(remote);
                sub.active_flows = sub.active_flows.saturating_add(1);
            }
            if held_pba_block {
                sub.pcp_held_ports = sub.pcp_held_ports.saturating_sub(1);
            }
            if sub.is_empty() {
                subs.remove(&sub_key);
            }
        } else if let Some(sub) = subs.get_mut(&sub_key) {
            if held_pba_block {
                sub.pcp_held_ports = sub.pcp_held_ports.saturating_sub(1);
            }
            if sub.is_empty() {
                subs.remove(&sub_key);
            }
        }
    }

    /// #20013: release a PBA block port reference held by an adopted PCP PEER
    /// lease when that lease finally unpins or expires, running the normal
    /// `active_ports == 0` -> `HoldDown`/`BlockFree` lifecycle.
    pub(crate) fn release_pba_pcp_hold(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        now_ns: u64,
    ) {
        if !self.config.enabled() {
            return;
        }
        let mut pending_logs: Vec<NatLogEvent> = Vec::new();
        {
            let shard = &self.shards[sub_key.shard_index()];
            let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sub) = subs.get_mut(&sub_key) {
                sub.pcp_held_ports = sub.pcp_held_ports.saturating_sub(1);
                let mut remove_idx = None;
                for (i, blk) in sub.blocks.iter_mut().enumerate() {
                    if blk.addr_index == addr_index && blk.contains_port(port) {
                        blk.active_ports = blk.active_ports.saturating_sub(1);
                        if now_ns > 0 {
                            blk.touch_activity(now_ns);
                        }
                        if self.config.active_block_timeout_ns == 0
                            && blk.active_ports == 0
                            && blk.state == PBA_STATE_ACTIVE
                        {
                            if let Some((blk_gen, immediate_free)) =
                                self.grids.get(blk.addr_index).and_then(|g| {
                                    g.transition_to_hold_down(
                                        blk.block_idx,
                                        sub_key,
                                        self.config.block_hold_down_ns,
                                        now_ns,
                                        blk.imported,
                                        &self.next_generation,
                                    )
                                })
                            {
                                blk.generation = blk_gen;
                                if immediate_free {
                                    if !blk.imported {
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
                                    }
                                    remove_idx = Some(i);
                                } else {
                                    blk.state = PBA_STATE_HOLD_DOWN;
                                    blk.hold_down_until_ns = now_ns
                                        .saturating_add(self.config.block_hold_down_ns)
                                        .min(MAX_HOLD_DOWN_UNTIL_NS);
                                }
                            }
                        }
                        break;
                    }
                }
                if let Some(i) = remove_idx {
                    sub.blocks.swap_remove(i);
                }
                if sub.is_empty() {
                    subs.remove(&sub_key);
                }
            }
        }
        for ev in pending_logs {
            self.log_ring.emit(ev);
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
        if let Some(remotes) = sub.overloaded_ports.get_mut(&(addr_index, port)) {
            if let Some(pos) = remotes.iter().position(|r| *r == remote) {
                remotes.swap_remove(pos);
                sub.active_flows = sub.active_flows.saturating_sub(1);
            }
            if !remotes.is_empty() {
                return false;
            }
            sub.overloaded_ports.remove(&(addr_index, port));
        } else {
            sub.active_flows = sub.active_flows.saturating_sub(1);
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
