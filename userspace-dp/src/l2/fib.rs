//! Sharded open-addressed L2 MAC learning table (`ShardedL2Fib`) (#19575).
//!
//! Design goals (HPC + DoS resilience + `#19576` VXLAN/EVPN readiness):
//! - **64 cache-line-padded shards** (`#[repr(align(128))]`), each backed by a
//!   fixed-size power-of-two open-addressed slot array (`512` slots/shard =>
//!   `32,768` total slots; 75% max load = `384`/shard, `24,576` aggregate).
//! - **Zero heap allocation on the datapath** (lookup, learn, station-move,
//!   backward-shift delete).
//! - **Steady-state read-only fast path**: `learn()` first checks under a shared
//!   `RwLock::read()` whether `(bd_id, mac)` is already learned on the same
//!   endpoint within [`MAC_REFRESH_DEBOUNCE_NS`] (1 second).
//! - **Keyed shard AND slot hash**: mixes `os_random_seed_u64()` into BOTH
//!   shard selection AND in-shard Fibonacci slot probing to defeat offline
//!   single-shard and single-slot probe-chain DoS attacks.
//! - **Exact lock-free per-BD dynamic capacity**: tracked via per-BD
//!   `AtomicU32` counters in an `ArcSwap<FxHashMap<u16, Arc<DomainLimitsEntry>>>`
//!   (no `RwLock` on `learn()`, static/BVI MACs never consume dynamic capacity).
//! - **Atomic generation-tagged static MAC reconciliation**: zero disappearance
//!   window during config reloads (upsert with epoch, then sweep stale epochs).

use arc_swap::ArcSwap;
use crate::hot_hash_seed::os_random_seed_u64;
use rustc_hash::FxHashMap;
use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Number of cache-line-padded shards (power of two).
pub(crate) const L2_FIB_NUM_SHARDS: usize = 64;

/// Slots per shard (power of two). 64 * 512 = 32,768 total slots.
pub(crate) const L2_FIB_SHARD_SLOTS: usize = 512;
const L2_FIB_SHARD_MASK: usize = L2_FIB_SHARD_SLOTS - 1;

/// 75% max load factor per shard (`384` entries/shard => `24,576` global max).
pub(crate) const L2_FIB_SHARD_MAX_LOAD: usize = (L2_FIB_SHARD_SLOTS * 3) / 4;

/// Default total MAC table capacity per bridge domain.
pub(crate) const DEFAULT_MAC_TABLE_SIZE: usize = L2_FIB_NUM_SHARDS * L2_FIB_SHARD_MAX_LOAD;

/// Default MAC aging time (300 seconds, standard Junos/IEEE 802.1D default).
pub(crate) const DEFAULT_MAC_AGING_SECS: u64 = 300;
pub(crate) const DEFAULT_MAC_AGING_NS: u64 = DEFAULT_MAC_AGING_SECS * 1_000_000_000;

/// Debounce interval for refreshing `last_seen_ns` on an already-learned MAC
/// whose endpoint has not moved: avoids write-lock acquisition on every packet.
pub(crate) const MAC_REFRESH_DEBOUNCE_NS: u64 = 1_000_000_000; // 1 second

/// Forwarding endpoint stored in an `L2Fib` entry.
/// Structured so `#19576` (VXLAN/EVPN) plugs remote VTEPs into the exact same table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum L2Endpoint {
    /// Local bridge member port (physical, VLAN sub-interface, or bond/RETH).
    LocalPort {
        ifindex: i32,
        bind_ifindex: i32,
        vlan_id: u16,
        redundancy_group: i32,
        split_horizon_group: u16,
    },
    /// Bridge Virtual Interface (`irb.<unit>`): terminates L2 straight into L3.
    Bvi { irb_ifindex: i32 },
    /// Remote VXLAN/EVPN VTEP (`#19576`).
    RemoteVtep {
        vni: u32,
        vtep_ip: IpAddr,
        split_horizon_group: u16,
        redundancy_group: i32,
    },
}

impl L2Endpoint {
    #[inline]
    pub(crate) fn redundancy_group(self) -> i32 {
        match self {
            L2Endpoint::LocalPort {
                redundancy_group, ..
            }
            | L2Endpoint::RemoteVtep {
                redundancy_group, ..
            } => redundancy_group,
            L2Endpoint::Bvi { .. } => 0,
        }
    }

    #[inline]
    pub(crate) fn is_bvi(self) -> bool {
        matches!(self, L2Endpoint::Bvi { .. })
    }
}

/// Outcome of a datapath source-MAC learn attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum L2LearnOutcome {
    /// Already learned on the same endpoint (refreshed or within debounce window).
    Refreshed,
    /// Newly installed dynamic MAC entry.
    Learned,
    /// Station moved from a previous endpoint to the new ingress endpoint.
    Moved { previous: L2Endpoint },
    /// Static / BVI entry blocked dynamic overwrite.
    StaticProtected,
    /// Rejected because shard or bridge-domain MAC cap was reached.
    TableFull,
    /// Ignored because source MAC is multicast/broadcast or all-zero.
    InvalidSourceMac,
}

/// Decoded MAC-table entry for operational display (`show bridge mac-table` / REST API).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct L2FibEntry {
    pub(crate) bd_id: u16,
    pub(crate) mac: [u8; 6],
    pub(crate) endpoint: L2Endpoint,
    pub(crate) is_static: bool,
    pub(crate) last_seen_ns: u64,
    pub(crate) age_secs: u64,
}

/// One open-addressed slot inside a shard.
/// `key == 0` marks an empty slot (`bd_id` is 1-based, so valid keys are always non-zero).
/// `evpn_imported` distinguishes EVPN control-plane Type-2 remote MACs (which may be
/// preempted by a dynamic `LocalPort` learn on remote->local station mobility, #19809)
/// from operator static MACs and BVI MACs (which remain strictly `StaticProtected`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct L2Slot {
    key: u64,
    endpoint: L2Endpoint,
    last_seen_ns: u64,
    static_epoch: u64,
    vlan_id: u16,
    is_static: bool,
    evpn_imported: bool,
}

impl Default for L2Slot {
    fn default() -> Self {
        Self {
            key: 0,
            endpoint: L2Endpoint::Bvi { irb_ifindex: 0 },
            last_seen_ns: 0,
            static_epoch: 0,
            vlan_id: 0,
            is_static: false,
            evpn_imported: false,
        }
    }
}

/// Per-bridge-domain dynamic/static limits and lock-free atomic occupancy counters.
#[derive(Debug)]
struct DomainLimitsEntry {
    max_entries: AtomicU32,
    aging_ns: AtomicU64,
    dynamic_count: AtomicU32,
    static_count: AtomicU32,
}

impl DomainLimitsEntry {
    fn new(max_entries: usize, aging_ns: u64) -> Self {
        let clamped_max = if max_entries == 0 {
            DEFAULT_MAC_TABLE_SIZE
        } else {
            max_entries
        }
        .min(u32::MAX as usize) as u32;
        let effective_aging = if aging_ns == 0 {
            DEFAULT_MAC_AGING_NS
        } else {
            aging_ns
        };
        Self {
            max_entries: AtomicU32::new(clamped_max),
            aging_ns: AtomicU64::new(effective_aging),
            dynamic_count: AtomicU32::new(0),
            static_count: AtomicU32::new(0),
        }
    }

    #[inline]
    fn try_reserve_dynamic(&self) -> bool {
        let cap = self.max_entries.load(Ordering::Relaxed);
        let mut cur = self.dynamic_count.load(Ordering::Relaxed);
        loop {
            if cur >= cap {
                return false;
            }
            match self.dynamic_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn dec_dynamic(&self) {
        let mut cur = self.dynamic_count.load(Ordering::Relaxed);
        loop {
            if cur == 0 {
                return;
            }
            match self.dynamic_count.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn inc_static(&self) {
        self.static_count.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn dec_static(&self) {
        let mut cur = self.static_count.load(Ordering::Relaxed);
        loop {
            if cur == 0 {
                return;
            }
            match self.static_count.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Pack `(bd_id, mac)` into a non-zero 64-bit key (`bd_id` MUST be >= 1).
#[inline(always)]
pub(crate) fn pack_l2_key(bd_id: u16, mac: [u8; 6]) -> u64 {
    let mac_u64 = (u64::from(mac[0]) << 40)
        | (u64::from(mac[1]) << 32)
        | (u64::from(mac[2]) << 24)
        | (u64::from(mac[3]) << 16)
        | (u64::from(mac[4]) << 8)
        | u64::from(mac[5]);
    (u64::from(bd_id) << 48) | mac_u64
}

#[inline(always)]
pub(crate) fn unpack_l2_key(key: u64) -> (u16, [u8; 6]) {
    let bd_id = (key >> 48) as u16;
    let mac = [
        ((key >> 40) & 0xff) as u8,
        ((key >> 32) & 0xff) as u8,
        ((key >> 24) & 0xff) as u8,
        ((key >> 16) & 0xff) as u8,
        ((key >> 8) & 0xff) as u8,
        (key & 0xff) as u8,
    ];
    (bd_id, mac)
}

#[inline(always)]
pub(crate) fn mac_is_learnable(mac: [u8; 6]) -> bool {
    // Reject multicast/broadcast (I/G bit set) and all-zero MAC.
    (mac[0] & 0x01) == 0 && mac != [0u8; 6]
}

#[inline(always)]
fn mix_vlan_into_hash_key(key: u64, vlan_id: u16) -> u64 {
    if vlan_id == 0 {
        key
    } else {
        key ^ u64::from(vlan_id).wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }
}

#[inline(always)]
fn fibonacci_slot(key: u64, vlan_id: u16, slot_seed: u64) -> usize {
    // Seeded 64-bit golden ratio multiplier; top 9 bits index 512 slots.
    let k = mix_vlan_into_hash_key(key, vlan_id);
    (((k ^ slot_seed).wrapping_mul(0x9e37_79b9_7f4a_7c15)) >> 55) as usize
}

#[inline(always)]
fn shard_for_key(key: u64, vlan_id: u16, seed: u64) -> usize {
    let k = mix_vlan_into_hash_key(key, vlan_id);
    let mixed = (k ^ seed).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((mixed ^ (mixed >> 32)) as usize) & (L2_FIB_NUM_SHARDS - 1)
}

/// Single open-addressed shard (512 slots, zero HashMap overhead).
#[derive(Debug)]
struct L2FibShard {
    slots: Box<[L2Slot; L2_FIB_SHARD_SLOTS]>,
    count: usize,
    slot_seed: u64,
}

impl L2FibShard {
    fn new(slot_seed: u64) -> Self {
        Self {
            slots: vec![L2Slot::default(); L2_FIB_SHARD_SLOTS]
                .into_boxed_slice()
                .try_into()
                .expect("exact L2_FIB_SHARD_SLOTS length"),
            count: 0,
            slot_seed,
        }
    }

    #[inline]
    fn lookup_slot(&self, key: u64, vlan_id: u16) -> Option<&L2Slot> {
        let mut idx = fibonacci_slot(key, vlan_id, self.slot_seed);
        for _ in 0..L2_FIB_SHARD_SLOTS {
            let slot = &self.slots[idx & L2_FIB_SHARD_MASK];
            if slot.key == key && slot.vlan_id == vlan_id {
                return Some(slot);
            }
            if slot.key == 0 {
                return None;
            }
            idx = idx.wrapping_add(1);
        }
        None
    }

    fn learn(
        &mut self,
        key: u64,
        vlan_id: u16,
        endpoint: L2Endpoint,
        now_ns: u64,
        limits: Option<&DomainLimitsEntry>,
    ) -> L2LearnOutcome {
        let mut idx = fibonacci_slot(key, vlan_id, self.slot_seed);
        for _ in 0..L2_FIB_SHARD_SLOTS {
            let slot_idx = idx & L2_FIB_SHARD_MASK;
            let slot = &mut self.slots[slot_idx];
            if slot.key == key && slot.vlan_id == vlan_id {
                if slot.is_static {
                    // Remote->local EVPN MAC mobility (#19809): a dynamic learn on a
                    // local bridge port preempts an EVPN-imported RemoteVtep entry so
                    // local traffic is switched locally and exported to FRR for Type-2
                    // mobility origination. Operator static MACs and BVIs remain strictly
                    // StaticProtected.
                    if slot.evpn_imported && matches!(endpoint, L2Endpoint::LocalPort { .. }) {
                        if let Some(lim) = limits
                            && !lim.try_reserve_dynamic()
                        {
                            return L2LearnOutcome::TableFull;
                        }
                        if let Some(lim) = limits {
                            lim.dec_static();
                        }
                        let prev = slot.endpoint;
                        slot.endpoint = endpoint;
                        slot.is_static = false;
                        slot.evpn_imported = false;
                        slot.static_epoch = 0;
                        slot.last_seen_ns = now_ns;
                        return L2LearnOutcome::Moved { previous: prev };
                    }
                    return L2LearnOutcome::StaticProtected;
                }
                let prev = slot.endpoint;
                slot.last_seen_ns = now_ns;
                if prev != endpoint {
                    slot.endpoint = endpoint;
                    return L2LearnOutcome::Moved { previous: prev };
                }
                return L2LearnOutcome::Refreshed;
            }
            if slot.key == 0 {
                if self.count >= L2_FIB_SHARD_MAX_LOAD {
                    return L2LearnOutcome::TableFull;
                }
                if let Some(lim) = limits
                    && !lim.try_reserve_dynamic()
                {
                    return L2LearnOutcome::TableFull;
                }
                *slot = L2Slot {
                    key,
                    endpoint,
                    last_seen_ns: now_ns,
                    static_epoch: 0,
                    vlan_id,
                    is_static: false,
                    evpn_imported: false,
                };
                self.count += 1;
                return L2LearnOutcome::Learned;
            }
            idx = idx.wrapping_add(1);
        }
        L2LearnOutcome::TableFull
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_static(
        &mut self,
        key: u64,
        vlan_id: u16,
        endpoint: L2Endpoint,
        now_ns: u64,
        epoch: u64,
        evpn_imported: bool,
        limits: Option<&DomainLimitsEntry>,
    ) -> bool {
        let mut idx = fibonacci_slot(key, vlan_id, self.slot_seed);
        for _ in 0..L2_FIB_SHARD_SLOTS {
            let slot_idx = idx & L2_FIB_SHARD_MASK;
            let slot = &mut self.slots[slot_idx];
            if slot.key == key && slot.vlan_id == vlan_id {
                if !slot.is_static
                    && let Some(lim) = limits
                {
                    lim.dec_dynamic();
                    lim.inc_static();
                }
                slot.endpoint = endpoint;
                slot.is_static = true;
                slot.evpn_imported = evpn_imported;
                slot.static_epoch = epoch;
                slot.last_seen_ns = now_ns;
                return true;
            }
            if slot.key == 0 {
                if self.count >= L2_FIB_SHARD_MAX_LOAD {
                    return false;
                }
                *slot = L2Slot {
                    key,
                    endpoint,
                    last_seen_ns: now_ns,
                    static_epoch: epoch,
                    vlan_id,
                    is_static: true,
                    evpn_imported,
                };
                self.count += 1;
                if let Some(lim) = limits {
                    lim.inc_static();
                }
                return true;
            }
            idx = idx.wrapping_add(1);
        }
        false
    }

    /// Evict the oldest dynamic (non-static) entry in this shard so high-priority
    /// BVI or configured static MAC upserts never lose to dynamic entries (#19659).
    fn evict_one_dynamic(&mut self, limits: &FxHashMap<u16, Arc<DomainLimitsEntry>>) -> bool {
        let mut victim: Option<(usize, u64)> = None;
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.key == 0 || slot.is_static {
                continue;
            }
            if victim.is_none_or(|(_, oldest_ns)| slot.last_seen_ns < oldest_ns) {
                victim = Some((i, slot.last_seen_ns));
            }
        }
        let Some((idx, _)) = victim else {
            return false;
        };
        let (bd_id, was_static) = self.delete_at(idx);
        if let Some(lim) = limits.get(&bd_id) {
            if was_static {
                lim.dec_static();
            } else {
                lim.dec_dynamic();
            }
        }
        true
    }

    /// Tombstone-free backward-shift deletion (keeps probe chains unbroken).
    /// Returns `(removed_bd_id, was_static)` so caller updates per-BD counters.
    fn delete_at(&mut self, mut i: usize) -> (u16, bool) {
        let victim = self.slots[i & L2_FIB_SHARD_MASK];
        let removed_bd = (victim.key >> 48) as u16;
        let was_static = victim.is_static;
        self.count = self.count.saturating_sub(1);

        let mut j = i;
        loop {
            self.slots[i & L2_FIB_SHARD_MASK] = L2Slot::default();
            loop {
                j = j.wrapping_add(1);
                let s = self.slots[j & L2_FIB_SHARD_MASK];
                if s.key == 0 {
                    return (removed_bd, was_static);
                }
                let h = fibonacci_slot(s.key, s.vlan_id, self.slot_seed);
                if (j.wrapping_sub(h) & L2_FIB_SHARD_MASK)
                    >= (j.wrapping_sub(i) & L2_FIB_SHARD_MASK)
                {
                    self.slots[i & L2_FIB_SHARD_MASK] = s;
                    i = j;
                    break;
                }
            }
        }
    }

    fn delete(
        &mut self,
        key: u64,
        vlan_id: u16,
        limits_map: &FxHashMap<u16, Arc<DomainLimitsEntry>>,
    ) -> bool {
        let mut idx = fibonacci_slot(key, vlan_id, self.slot_seed);
        for _ in 0..L2_FIB_SHARD_SLOTS {
            let slot_idx = idx & L2_FIB_SHARD_MASK;
            let s = &self.slots[slot_idx];
            if s.key == key && s.vlan_id == vlan_id {
                let (bd_id, was_static) = self.delete_at(slot_idx);
                if let Some(lim) = limits_map.get(&bd_id) {
                    if was_static {
                        lim.dec_static();
                    } else {
                        lim.dec_dynamic();
                    }
                }
                return true;
            }
            if s.key == 0 {
                return false;
            }
            idx = idx.wrapping_add(1);
        }
        false
    }

    fn delete_where<F>(
        &mut self,
        limits_map: &FxHashMap<u16, Arc<DomainLimitsEntry>>,
        mut pred: F,
    ) -> usize
    where
        F: FnMut(&L2Slot) -> bool,
    {
        let mut removed = 0usize;
        let mut i = 0usize;
        while i < L2_FIB_SHARD_SLOTS {
            let s = self.slots[i];
            if s.key != 0 && pred(&s) {
                let (bd_id, was_static) = self.delete_at(i);
                if let Some(lim) = limits_map.get(&bd_id) {
                    if was_static {
                        lim.dec_static();
                    } else {
                        lim.dec_dynamic();
                    }
                }
                removed += 1;
                // Re-examine slot i because backward-shift may have moved another entry here.
                continue;
            }
            i += 1;
        }
        removed
    }
}

/// Cache-line-padded shard wrapper (128 bytes eliminates false sharing on dual-line prefetchers).
#[repr(align(128))]
#[derive(Debug)]
pub(crate) struct PaddedShard {
    lock: RwLock<L2FibShard>,
}

// Compile-time HPC layout pins (mandated by GEMINI.md / docs/engineering-standards-hpc.md).
const _: () = assert!(std::mem::align_of::<PaddedShard>() == 128);
const _: () = assert!(std::mem::size_of::<PaddedShard>() % 128 == 0);
const _: () = assert!(std::mem::size_of::<L2Slot>() <= 64);

/// #20413: Per-worker direct-mapped L1-resident FDB read cache validated by
/// `ShardedL2Fib::mut_epoch` (read-only shared cache line in steady state).
/// Eliminates shared `RwLock::read()` atomic RMWs on known-unicast `lookup`
/// and steady-state `learn` debounce while staying 100% coherent on every write.
const L2_LOCAL_CACHE_SLOTS: usize = 512;
const L2_LOCAL_CACHE_MASK: usize = L2_LOCAL_CACHE_SLOTS - 1;

static NEXT_L2_FIB_ID: AtomicU32 = AtomicU32::new(1);

#[derive(Clone, Copy, Debug)]
struct LocalFibCacheSlot {
    key: u64,
    fib_epoch: u64,
    last_refresh_ns: u64,
    endpoint: L2Endpoint,
    fib_id: u32,
    vlan_id: u16,
    is_static: bool,
    evpn_imported: bool,
}

const _: () = assert!(std::mem::size_of::<LocalFibCacheSlot>() <= 64);

impl Default for LocalFibCacheSlot {
    fn default() -> Self {
        Self {
            key: 0,
            fib_epoch: 0,
            last_refresh_ns: 0,
            endpoint: L2Endpoint::Bvi { irb_ifindex: 0 },
            fib_id: 0,
            vlan_id: 0,
            is_static: false,
            evpn_imported: false,
        }
    }
}

struct LocalFibCache {
    slots: Box<[LocalFibCacheSlot; L2_LOCAL_CACHE_SLOTS]>,
}

impl LocalFibCache {
    fn new() -> Self {
        Self {
            slots: vec![LocalFibCacheSlot::default(); L2_LOCAL_CACHE_SLOTS]
                .into_boxed_slice()
                .try_into()
                .expect("exact L2_LOCAL_CACHE_SLOTS length"),
        }
    }

    #[inline(always)]
    fn slot_idx(key: u64, vlan_id: u16, seed: u64) -> usize {
        let k = mix_vlan_into_hash_key(key, vlan_id);
        let mixed = (k ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ((mixed ^ (mixed >> 32)) as usize) & L2_LOCAL_CACHE_MASK
    }
}

thread_local! {
    static L2_LOCAL_FIB_CACHE: RefCell<Option<LocalFibCache>> = const { RefCell::new(None) };
}

#[repr(align(64))]
#[derive(Debug)]
struct AlignedAtomicU64(AtomicU64);

/// 64-shard cache-line-padded L2 MAC forwarding database.
#[derive(Debug)]
pub(crate) struct ShardedL2Fib {
    shards: Box<[PaddedShard; L2_FIB_NUM_SHARDS]>,
    hash_seed: u64,
    fib_id: u32,
    /// Bumped under shard write lock on every structural FDB mutation (#20413).
    mut_epoch: AlignedAtomicU64,
    limits: ArcSwap<FxHashMap<u16, Arc<DomainLimitsEntry>>>,
    limits_write_mu: std::sync::Mutex<()>,
    static_epoch_gen: AtomicU64,
    #[cfg(test)]
    shard_read_locks_for_test: AtomicU64,
}

impl Default for ShardedL2Fib {
    fn default() -> Self {
        Self::new()
    }
}

/// One capacity-rejected static/BVI/EVPN upsert deferred until the stale-static
/// sweep holds the owning shard's write lock (#19659).
pub(crate) struct DeferredStaticUpsert {
    pub(crate) bd_id: u16,
    pub(crate) vlan_id: u16,
    pub(crate) mac: [u8; 6],
    pub(crate) endpoint: L2Endpoint,
    /// True for BVI and configured static MACs: allowed to evict a dynamic MAC
    /// if the shard is still full after sweeping stale static entries, and
    /// counted as a failure if the shard is full of active static entries.
    pub(crate) high_priority: bool,
    /// True for EVPN Type-2 imported remote MACs (preemptable by local dynamic learn, #19809).
    pub(crate) evpn_imported: bool,
}

impl ShardedL2Fib {
    pub(crate) fn new() -> Self {
        let hash_seed = os_random_seed_u64();
        let slot_seed = hash_seed.rotate_left(17) ^ 0x517c_c1b7_2722_0a95;
        let mut vec = Vec::with_capacity(L2_FIB_NUM_SHARDS);
        for _ in 0..L2_FIB_NUM_SHARDS {
            vec.push(PaddedShard {
                lock: RwLock::new(L2FibShard::new(slot_seed)),
            });
        }
        Self {
            shards: vec
                .into_boxed_slice()
                .try_into()
                .expect("exact L2_FIB_NUM_SHARDS length"),
            hash_seed,
            fib_id: NEXT_L2_FIB_ID.fetch_add(1, Ordering::Relaxed),
            mut_epoch: AlignedAtomicU64(AtomicU64::new(1)),
            limits: ArcSwap::from_pointee(FxHashMap::default()),
            limits_write_mu: std::sync::Mutex::new(()),
            static_epoch_gen: AtomicU64::new(0),
            #[cfg(test)]
            shard_read_locks_for_test: AtomicU64::new(0),
        }
    }

    #[inline(always)]
    fn bump_mut_epoch(&self) {
        self.mut_epoch.0.fetch_add(1, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn shard_read_locks_for_test(&self) -> u64 {
        self.shard_read_locks_for_test.load(Ordering::Relaxed)
    }

    /// Allocate a fresh monotonic epoch for atomic mark-and-sweep static MAC reconciliation.
    pub(crate) fn next_static_epoch(&self) -> u64 {
        self.static_epoch_gen.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Update or insert per-domain limits without resetting live dynamic/static occupancy counts.
    pub(crate) fn set_domain_limits(&self, bd_id: u16, max_entries: usize, aging_ns: u64) {
        if bd_id == 0 {
            return;
        }
        let clamped_max = if max_entries == 0 {
            DEFAULT_MAC_TABLE_SIZE
        } else {
            max_entries
        }
        .min(u32::MAX as usize) as u32;
        let effective_aging = if aging_ns == 0 {
            DEFAULT_MAC_AGING_NS
        } else {
            aging_ns
        };
        let _mu = self.limits_write_mu.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.limits.load();
        if let Some(existing) = cur.get(&bd_id) {
            existing.max_entries.store(clamped_max, Ordering::Relaxed);
            existing.aging_ns.store(effective_aging, Ordering::Relaxed);
            return;
        }
        let mut next = (**cur).clone();
        next.insert(
            bd_id,
            Arc::new(DomainLimitsEntry::new(max_entries, aging_ns)),
        );
        self.limits.store(Arc::new(next));
    }

    fn ensure_domain_entry(&self, bd_id: u16) -> Arc<DomainLimitsEntry> {
        let cur = self.limits.load();
        if let Some(entry) = cur.get(&bd_id) {
            return Arc::clone(entry);
        }
        self.set_domain_limits(bd_id, DEFAULT_MAC_TABLE_SIZE, DEFAULT_MAC_AGING_NS);
        let after = self.limits.load();
        Arc::clone(
            after
                .get(&bd_id)
                .expect("domain entry inserted by set_domain_limits"),
        )
    }

    /// Steady-state lock-free unicast MAC lookup via epoch-validated thread-local
    /// L1 cache (#20413); falls back to shard read lock only on cold/post-write misses.
    #[inline]
    pub(crate) fn lookup(&self, bd_id: u16, mac: [u8; 6]) -> Option<(L2Endpoint, bool)> {
        self.lookup_vlan(bd_id, 0, mac)
    }

    /// VLAN-scoped unicast MAC lookup (#20028): `vlan_id == 0` for single-VLAN
    /// bridge domains, or the member's domain VID for multi-VLAN `vlan-id-list` BDs.
    #[inline]
    pub(crate) fn lookup_vlan(
        &self,
        bd_id: u16,
        vlan_id: u16,
        mac: [u8; 6],
    ) -> Option<(L2Endpoint, bool)> {
        if bd_id == 0 {
            return None;
        }
        let key = pack_l2_key(bd_id, mac);
        let cur_epoch = self.mut_epoch.0.load(Ordering::Acquire);
        let cache_idx = LocalFibCache::slot_idx(key, vlan_id, self.hash_seed);
        let cached = L2_LOCAL_FIB_CACHE.with(|cell| {
            let guard = cell.borrow();
            let cache = guard.as_ref()?;
            let s = &cache.slots[cache_idx];
            (s.fib_id == self.fib_id
                && s.key == key
                && s.vlan_id == vlan_id
                && s.fib_epoch == cur_epoch)
                .then_some((s.endpoint, s.is_static))
        });
        if cached.is_some() {
            return cached;
        }

        let shard = &self.shards[shard_for_key(key, vlan_id, self.hash_seed)];
        #[cfg(test)]
        self.shard_read_locks_for_test
            .fetch_add(1, Ordering::Relaxed);
        let (hit, snap_epoch) = {
            let guard = shard.lock.read().unwrap_or_else(|e| e.into_inner());
            let snap_epoch = self.mut_epoch.0.load(Ordering::Acquire);
            let hit = guard
                .lookup_slot(key, vlan_id)
                .map(|s| (s.endpoint, s.is_static, s.evpn_imported, s.last_seen_ns));
            (hit, snap_epoch)
        };
        if let Some((endpoint, is_static, evpn_imported, last_seen_ns)) = hit {
            L2_LOCAL_FIB_CACHE.with(|cell| {
                let mut guard = cell.borrow_mut();
                let cache = guard.get_or_insert_with(LocalFibCache::new);
                cache.slots[cache_idx] = LocalFibCacheSlot {
                    key,
                    fib_epoch: snap_epoch,
                    last_refresh_ns: last_seen_ns,
                    endpoint,
                    fib_id: self.fib_id,
                    vlan_id,
                    is_static,
                    evpn_imported,
                };
            });
            return Some((endpoint, is_static));
        }
        None
    }

    /// Datapath source-MAC learning with lock-free thread-local debounce cache (#20413)
    /// and 1-second authoritative shard refresh.
    #[inline]
    pub(crate) fn learn(
        &self,
        bd_id: u16,
        mac: [u8; 6],
        endpoint: L2Endpoint,
        now_ns: u64,
    ) -> L2LearnOutcome {
        self.learn_vlan(bd_id, 0, mac, endpoint, now_ns)
    }

    /// VLAN-scoped source-MAC learning (#20028).
    #[inline]
    pub(crate) fn learn_vlan(
        &self,
        bd_id: u16,
        vlan_id: u16,
        mac: [u8; 6],
        endpoint: L2Endpoint,
        now_ns: u64,
    ) -> L2LearnOutcome {
        if bd_id == 0 || !mac_is_learnable(mac) {
            return L2LearnOutcome::InvalidSourceMac;
        }
        let key = pack_l2_key(bd_id, mac);
        let cur_epoch = self.mut_epoch.0.load(Ordering::Acquire);
        let cache_idx = LocalFibCache::slot_idx(key, vlan_id, self.hash_seed);
        let fast = L2_LOCAL_FIB_CACHE.with(|cell| {
            let guard = cell.borrow();
            let cache = guard.as_ref()?;
            let s = &cache.slots[cache_idx];
            if s.fib_id == self.fib_id
                && s.key == key
                && s.vlan_id == vlan_id
                && s.fib_epoch == cur_epoch
            {
                if s.is_static {
                    if !(s.evpn_imported && matches!(endpoint, L2Endpoint::LocalPort { .. })) {
                        return Some(L2LearnOutcome::StaticProtected);
                    }
                } else if s.endpoint == endpoint
                    && now_ns.saturating_sub(s.last_refresh_ns) < MAC_REFRESH_DEBOUNCE_NS
                {
                    return Some(L2LearnOutcome::Refreshed);
                }
            }
            None
        });
        if let Some(outcome) = fast {
            return outcome;
        }

        let shard = &self.shards[shard_for_key(key, vlan_id, self.hash_seed)];
        #[cfg(test)]
        self.shard_read_locks_for_test
            .fetch_add(1, Ordering::Relaxed);
        let read_hit = {
            let guard = shard.lock.read().unwrap_or_else(|e| e.into_inner());
            let snap_epoch = self.mut_epoch.0.load(Ordering::Acquire);
            guard.lookup_slot(key, vlan_id).and_then(|slot| {
                if slot.is_static {
                    if !(slot.evpn_imported && matches!(endpoint, L2Endpoint::LocalPort { .. })) {
                        return Some((
                            L2LearnOutcome::StaticProtected,
                            slot.endpoint,
                            true,
                            slot.evpn_imported,
                            slot.last_seen_ns,
                            snap_epoch,
                        ));
                    }
                } else if slot.endpoint == endpoint
                    && now_ns.saturating_sub(slot.last_seen_ns) < MAC_REFRESH_DEBOUNCE_NS
                {
                    return Some((
                        L2LearnOutcome::Refreshed,
                        slot.endpoint,
                        false,
                        false,
                        slot.last_seen_ns,
                        snap_epoch,
                    ));
                }
                None
            })
        };
        if let Some((outcome, ep, is_static, evpn_imported, last_seen_ns, snap_epoch)) = read_hit {
            L2_LOCAL_FIB_CACHE.with(|cell| {
                let mut guard = cell.borrow_mut();
                let cache = guard.get_or_insert_with(LocalFibCache::new);
                cache.slots[cache_idx] = LocalFibCacheSlot {
                    key,
                    fib_epoch: snap_epoch,
                    last_refresh_ns: last_seen_ns,
                    endpoint: ep,
                    fib_id: self.fib_id,
                    vlan_id,
                    is_static,
                    evpn_imported,
                };
            });
            return outcome;
        }

        let limits_guard = self.limits.load();
        let entry_opt = limits_guard.get(&bd_id).cloned();
        let entry = match entry_opt {
            Some(e) => e,
            None => self.ensure_domain_entry(bd_id),
        };
        let (outcome, post_epoch) = {
            let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
            let outcome = guard.learn(key, vlan_id, endpoint, now_ns, Some(&entry));
            if matches!(
                outcome,
                L2LearnOutcome::Learned | L2LearnOutcome::Moved { .. }
            ) {
                self.bump_mut_epoch();
            }
            (outcome, self.mut_epoch.0.load(Ordering::Acquire))
        };
        if matches!(
            outcome,
            L2LearnOutcome::Learned | L2LearnOutcome::Moved { .. } | L2LearnOutcome::Refreshed
        ) {
            L2_LOCAL_FIB_CACHE.with(|cell| {
                let mut guard = cell.borrow_mut();
                let cache = guard.get_or_insert_with(LocalFibCache::new);
                cache.slots[cache_idx] = LocalFibCacheSlot {
                    key,
                    fib_epoch: post_epoch,
                    last_refresh_ns: now_ns,
                    endpoint,
                    fib_id: self.fib_id,
                    vlan_id,
                    is_static: false,
                    evpn_imported: false,
                };
            });
        }
        outcome
    }

    /// Install a permanent static (or BVI) MAC entry with explicit generation epoch.
    pub(crate) fn insert_static_with_epoch(
        &self,
        bd_id: u16,
        mac: [u8; 6],
        endpoint: L2Endpoint,
        now_ns: u64,
        epoch: u64,
    ) -> bool {
        self.insert_static_with_epoch_kind(bd_id, 0, mac, endpoint, now_ns, epoch, false)
    }

    /// VLAN-scoped static (or BVI) MAC install with explicit generation epoch (#20028).
    pub(crate) fn insert_static_with_epoch_vlan(
        &self,
        bd_id: u16,
        vlan_id: u16,
        mac: [u8; 6],
        endpoint: L2Endpoint,
        now_ns: u64,
        epoch: u64,
    ) -> bool {
        self.insert_static_with_epoch_kind(bd_id, vlan_id, mac, endpoint, now_ns, epoch, false)
    }

    /// Install an EVPN Type-2 imported remote MAC entry with explicit generation epoch.
    /// Marked `evpn_imported = true` so a local dynamic `LocalPort` learn can preempt
    /// it on remote->local station mobility (#19809) while remaining protected from
    /// aging and data-plane remote-VTEP overwrites.
    pub(crate) fn insert_evpn_with_epoch(
        &self,
        bd_id: u16,
        mac: [u8; 6],
        endpoint: L2Endpoint,
        now_ns: u64,
        epoch: u64,
    ) -> bool {
        self.insert_static_with_epoch_kind(bd_id, 0, mac, endpoint, now_ns, epoch, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_static_with_epoch_kind(
        &self,
        bd_id: u16,
        vlan_id: u16,
        mac: [u8; 6],
        endpoint: L2Endpoint,
        now_ns: u64,
        epoch: u64,
        evpn_imported: bool,
    ) -> bool {
        if bd_id == 0 {
            return false;
        }
        let entry = self.ensure_domain_entry(bd_id);
        let key = pack_l2_key(bd_id, mac);
        let shard = &self.shards[shard_for_key(key, vlan_id, self.hash_seed)];
        let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
        let ok =
            guard.insert_static(key, vlan_id, endpoint, now_ns, epoch, evpn_imported, Some(&entry));
        if ok {
            self.bump_mut_epoch();
        }
        ok
    }

    /// Install a permanent static (or BVI) MAC entry using the current epoch.
    pub(crate) fn insert_static(
        &self,
        bd_id: u16,
        mac: [u8; 6],
        endpoint: L2Endpoint,
        now_ns: u64,
    ) -> bool {
        let epoch = self.static_epoch_gen.load(Ordering::Acquire);
        self.insert_static_with_epoch(bd_id, mac, endpoint, now_ns, epoch)
    }

    /// Sweep ONLY static entries not stamped with `active_epoch` (atomic mark-and-sweep).
    pub(crate) fn sweep_stale_static_entries(&self, active_epoch: u64) -> usize {
        let limits_map = self.limits.load();
        let mut removed = 0;
        for shard in self.shards.iter() {
            let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
            let delta = guard.delete_where(&limits_map, |s| {
                s.is_static && s.static_epoch != active_epoch
            });
            if delta > 0 {
                self.bump_mut_epoch();
                removed += delta;
            }
        }
        removed
    }

    /// Atomically sweep stale static entries and retry deferred static/BVI/EVPN
    /// upserts within the **same** per-shard write lock so concurrent `learn()`
    /// calls cannot steal newly freed slots (#19659).
    /// Returns `(stale_removed, high_priority_failures)`.
    pub(crate) fn sweep_stale_static_and_retry_deferred(
        &self,
        active_epoch: u64,
        now_ns: u64,
        deferred: &[DeferredStaticUpsert],
    ) -> (usize, usize) {
        if deferred.is_empty() {
            return (self.sweep_stale_static_entries(active_epoch), 0);
        }
        let mut per_shard: FxHashMap<usize, Vec<usize>> = FxHashMap::default();
        for (idx, item) in deferred.iter().enumerate() {
            if item.bd_id == 0 {
                continue;
            }
            let _ = self.ensure_domain_entry(item.bd_id);
            let key = pack_l2_key(item.bd_id, item.mac);
            let shard_idx = shard_for_key(key, item.vlan_id, self.hash_seed);
            per_shard.entry(shard_idx).or_default().push(idx);
        }

        let limits_map = self.limits.load();
        let mut removed = 0usize;
        let mut high_priority_failures = 0usize;
        for (shard_idx, shard) in self.shards.iter().enumerate() {
            let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
            let mut mutated = false;
            let delta = guard.delete_where(&limits_map, |s| {
                s.is_static && s.static_epoch != active_epoch
            });
            if delta > 0 {
                removed += delta;
                mutated = true;
            }
            if let Some(indices) = per_shard.get(&shard_idx) {
                for &idx in indices {
                    let item = &deferred[idx];
                    let key = pack_l2_key(item.bd_id, item.mac);
                    let lim = limits_map.get(&item.bd_id).map(|e| e.as_ref());
                    let mut ok = guard.insert_static(
                        key,
                        item.vlan_id,
                        item.endpoint,
                        now_ns,
                        active_epoch,
                        item.evpn_imported,
                        lim,
                    );
                    if !ok && item.high_priority && guard.evict_one_dynamic(&limits_map) {
                        mutated = true;
                        ok = guard.insert_static(
                            key,
                            item.vlan_id,
                            item.endpoint,
                            now_ns,
                            active_epoch,
                            item.evpn_imported,
                            lim,
                        );
                    }
                    if ok {
                        mutated = true;
                    } else if item.high_priority {
                        high_priority_failures += 1;
                    }
                }
            }
            if mutated {
                self.bump_mut_epoch();
            }
        }
        (removed, high_priority_failures)
    }

    /// Remove a single MAC entry (static or dynamic).
    pub(crate) fn delete(&self, bd_id: u16, mac: [u8; 6]) -> bool {
        if bd_id == 0 {
            return false;
        }
        let limits_map = self.limits.load();
        let key = pack_l2_key(bd_id, mac);
        let shard = &self.shards[shard_for_key(key, 0, self.hash_seed)];
        let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
        let deleted = guard.delete(key, 0, &limits_map);
        if deleted {
            self.bump_mut_epoch();
        }
        deleted
    }

    /// Clear dynamic MAC entries (optionally filtered to one bridge domain).
    pub(crate) fn clear_dynamic(&self, bd_filter: Option<u16>) -> usize {
        let limits_map = self.limits.load();
        let mut removed = 0;
        for shard in self.shards.iter() {
            let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
            let delta = guard.delete_where(&limits_map, |s| {
                !s.is_static && bd_filter.is_none_or(|want| (s.key >> 48) as u16 == want)
            });
            if delta > 0 {
                self.bump_mut_epoch();
                removed += delta;
            }
        }
        removed
    }

    /// Retain only entries whose bridge domain is in `valid_bds`.
    pub(crate) fn retain_domains(&self, valid_bds: &[u16]) -> usize {
        let limits_map = self.limits.load();
        let mut removed = 0;
        for shard in self.shards.iter() {
            let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
            let delta = guard.delete_where(&limits_map, |s| {
                let bd = (s.key >> 48) as u16;
                !valid_bds.contains(&bd)
            });
            if delta > 0 {
                self.bump_mut_epoch();
                removed += delta;
            }
        }
        let _mu = self.limits_write_mu.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.limits.load();
        let mut next = (**cur).clone();
        next.retain(|bd, _| valid_bds.contains(bd));
        self.limits.store(Arc::new(next));
        removed
    }

    /// Purge all dynamic MACs learned on members belonging to a redundancy group.
    pub(crate) fn purge_by_rg(&self, rg_id: i32) -> usize {
        if rg_id <= 0 {
            return 0;
        }
        let limits_map = self.limits.load();
        let mut removed = 0;
        for shard in self.shards.iter() {
            let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
            let delta = guard.delete_where(&limits_map, |s| {
                !s.is_static && s.endpoint.redundancy_group() == rg_id
            });
            if delta > 0 {
                self.bump_mut_epoch();
                removed += delta;
            }
        }
        removed
    }

    /// Prune dynamic data-learned `RemoteVtep` MAC entries that fail `keep(bd_id, vni, vtep_ip)`
    /// while leaving static/EVPN-owned and local-port entries untouched (#19663).
    pub(crate) fn prune_dynamic_remote_vteps<F>(&self, keep: F) -> usize
    where
        F: Fn(u16, u32, IpAddr) -> bool,
    {
        let limits_map = self.limits.load();
        let mut removed = 0;
        for shard in self.shards.iter() {
            let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
            let delta = guard.delete_where(&limits_map, |s| {
                if s.is_static {
                    return false;
                }
                if let L2Endpoint::RemoteVtep { vni, vtep_ip, .. } = s.endpoint {
                    let bd_id = (s.key >> 48) as u16;
                    !keep(bd_id, vni, vtep_ip)
                } else {
                    false
                }
            });
            if delta > 0 {
                self.bump_mut_epoch();
                removed += delta;
            }
        }
        removed
    }

    /// Sweep expired dynamic entries across all 64 shards using per-domain aging timeouts.
    pub(crate) fn sweep_aged(&self, now_ns: u64) -> usize {
        let limits_map = self.limits.load();
        let mut removed = 0;
        for shard in self.shards.iter() {
            let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
            let delta = guard.delete_where(&limits_map, |s| {
                if s.is_static {
                    return false;
                }
                let bd = (s.key >> 48) as u16;
                let timeout = limits_map
                    .get(&bd)
                    .map(|l| l.aging_ns.load(Ordering::Relaxed))
                    .unwrap_or(DEFAULT_MAC_AGING_NS);
                now_ns.saturating_sub(s.last_seen_ns) >= timeout
            });
            if delta > 0 {
                self.bump_mut_epoch();
                removed += delta;
            }
        }
        removed
    }

    /// Total live entries across all shards.
    pub(crate) fn len(&self) -> usize {
        let mut total = 0;
        for shard in self.shards.iter() {
            let guard = shard.lock.read().unwrap_or_else(|e| e.into_inner());
            total += guard.count;
        }
        total
    }

    #[cfg(test)]
    pub(crate) fn shard_index_for(&self, bd_id: u16, mac: [u8; 6]) -> usize {
        shard_for_key(pack_l2_key(bd_id, mac), 0, self.hash_seed)
    }

    /// Count live entries (dynamic + static) in one bridge domain in O(1).
    pub(crate) fn count_for_domain(&self, bd_id: u16) -> usize {
        let limits_map = self.limits.load();
        limits_map
            .get(&bd_id)
            .map(|e| {
                (e.dynamic_count.load(Ordering::Relaxed) + e.static_count.load(Ordering::Relaxed))
                    as usize
            })
            .unwrap_or(0)
    }

    /// Count live dynamic entries in one bridge domain in O(1).
    #[cfg(test)]
    pub(crate) fn dynamic_count_for_domain(&self, bd_id: u16) -> usize {
        let limits_map = self.limits.load();
        limits_map
            .get(&bd_id)
            .map(|e| e.dynamic_count.load(Ordering::Relaxed) as usize)
            .unwrap_or(0)
    }

    /// Snapshot live MAC entries for `show bridge mac-table` / REST API.
    pub(crate) fn snapshot_entries(
        &self,
        bd_filter: Option<u16>,
        include_bvi: bool,
        now_ns: u64,
    ) -> Vec<L2FibEntry> {
        let mut out = Vec::new();
        for shard in self.shards.iter() {
            let guard = shard.lock.read().unwrap_or_else(|e| e.into_inner());
            for slot in guard.slots.iter() {
                if slot.key == 0 {
                    continue;
                }
                if !include_bvi && slot.endpoint.is_bvi() {
                    continue;
                }
                let (bd_id, mac) = unpack_l2_key(slot.key);
                if bd_filter.is_some_and(|want| want != bd_id) {
                    continue;
                }
                let age_secs = if slot.is_static {
                    0
                } else {
                    now_ns.saturating_sub(slot.last_seen_ns) / 1_000_000_000
                };
                out.push(L2FibEntry {
                    bd_id,
                    mac,
                    endpoint: slot.endpoint,
                    is_static: slot.is_static,
                    last_seen_ns: slot.last_seen_ns,
                    age_secs,
                });
            }
        }
        out.sort_by(|a, b| a.bd_id.cmp(&b.bd_id).then_with(|| a.mac.cmp(&b.mac)));
        out
    }

    /// Snapshot live, non-expired, dynamically learned `LocalPort` MAC entries
    /// (excluding static, BVI, and `RemoteVtep` entries) for EVPN Type-2 export (#19809).
    /// Takes only per-shard shared read locks and bounds the deterministically sorted
    /// output to `max_entries` (when `max_entries > 0`). Returns `(entries, truncated)`.
    pub(crate) fn snapshot_local_dynamic_entries(
        &self,
        bd_filter: Option<u16>,
        now_ns: u64,
        max_entries: usize,
    ) -> (Vec<L2FibEntry>, bool) {
        let limits_map = self.limits.load();
        let mut out = Vec::new();
        for shard in self.shards.iter() {
            let guard = shard.lock.read().unwrap_or_else(|e| e.into_inner());
            for slot in guard.slots.iter() {
                if slot.key == 0 || slot.is_static {
                    continue;
                }
                if !matches!(slot.endpoint, L2Endpoint::LocalPort { .. }) {
                    continue;
                }
                let (bd_id, mac) = unpack_l2_key(slot.key);
                if bd_filter.is_some_and(|want| want != bd_id) {
                    continue;
                }
                let aging_ns = limits_map
                    .get(&bd_id)
                    .map(|l| l.aging_ns.load(Ordering::Relaxed))
                    .unwrap_or(DEFAULT_MAC_AGING_NS);
                let elapsed_ns = now_ns.saturating_sub(slot.last_seen_ns);
                if elapsed_ns >= aging_ns {
                    continue;
                }
                out.push(L2FibEntry {
                    bd_id,
                    mac,
                    endpoint: slot.endpoint,
                    is_static: false,
                    last_seen_ns: slot.last_seen_ns,
                    age_secs: elapsed_ns / 1_000_000_000,
                });
            }
        }
        // Skip sorting when caller requests an unbounded scan (`max_entries == 0`)
        // and performs its own post-filter sort + cap (#19809).
        if max_entries > 0 {
            out.sort_by(|a, b| a.bd_id.cmp(&b.bd_id).then_with(|| a.mac.cmp(&b.mac)));
            if out.len() > max_entries {
                out.truncate(max_entries);
                return (out, true);
            }
        }
        (out, false)
    }
}
