//! #20306: 64-way sharded per-(ingress-zone, IP) quota index for inherited HA
//! `SyncImport` / `SyncLiveness` sessions stored in `ShardedSharedSessions`.
//!
//! After `#18792` removed eager `UpsertSynced` worker fan-out, idle inherited
//! sessions live only in `ShardedSharedSessions` until their first packet
//! materializes them onto a worker. Without this index, `new_flow_session_limit_drop`
//! (which reads `SessionTable::session_limit_src_count` / `dst_count`) saw 0
//! for every idle inherited session, letting a source already at its cap open a
//! fresh full allowance immediately after failover.
//!
//! ## HPC & Lock-Free Fast-Path Contract
//! - Established packet fast paths NEVER read this index (only new-flow miss
//!   admission calls `session_limit_src_count` / `session_limit_dst_count`).
//! - When no `SyncImport` rows exist (`total_entries == 0`), reads exit on one
//!   relaxed/acquire atomic load with ZERO mutex acquisitions.
//! - Multi-worker partitioning (`partition_worker_share`) splits `total` evenly
//!   across `shard_width` workers (sum across `0..shard_width == total`),
//!   preserving `#18640`'s one-charge-per-node contract.
//! - Each worker subtracts its own already-counted local inherited rows
//!   (`local_inherited_*_counts`) before adding `share`, guaranteeing ZERO
//!   double-counting as inherited sessions lazily materialize.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::hot_hash_seed::HotPathSeededState;
use crate::sharded::{PaddedShard, ShardedMap};

const SHARED_LIMIT_SHARDS: usize = 64;

type ZoneIpKey = (u32, IpAddr);
type ZoneIpCountMap = HashMap<ZoneIpKey, u32, HotPathSeededState>;

/// 64-way cache-padded sharded per-(ingress_zone, IP) counts of forward
/// `SyncImport` / `SyncLiveness` rows currently live in `ShardedSharedSessions`.
pub(crate) struct SharedSyncImportLimitIndex {
    src_counts: ShardedMap<ZoneIpKey, Mutex<ZoneIpCountMap>, SHARED_LIMIT_SHARDS>,
    dst_counts: ShardedMap<ZoneIpKey, Mutex<ZoneIpCountMap>, SHARED_LIMIT_SHARDS>,
    total_entries: PaddedShard<AtomicUsize>,
}

const _: () = assert!(std::mem::align_of::<PaddedShard<Mutex<ZoneIpCountMap>>>() == 128);
const _: () = assert!(std::mem::size_of::<PaddedShard<Mutex<ZoneIpCountMap>>>() >= 128);

impl Default for SharedSyncImportLimitIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SharedSyncImportLimitIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedSyncImportLimitIndex")
            .field("total_entries", &self.total_entries())
            .finish()
    }
}

/// Partition `total` evenly across `width` workers so the sum across
/// `shard_index in 0..width` equals `total` exactly.
#[inline]
pub(crate) fn partition_worker_share(total: u32, shard_index: u32, shard_width: u32) -> u32 {
    if shard_width <= 1 || total == 0 {
        return total;
    }
    let idx = shard_index % shard_width;
    let base = total / shard_width;
    let rem = total % shard_width;
    base + u32::from(idx < rem)
}

impl SharedSyncImportLimitIndex {
    pub(crate) fn new() -> Self {
        Self {
            src_counts: ShardedMap::new(),
            dst_counts: ShardedMap::new(),
            total_entries: PaddedShard::new(AtomicUsize::new(0)),
        }
    }

    #[inline]
    pub(crate) fn total_entries(&self) -> usize {
        self.total_entries.get().load(Ordering::Acquire)
    }

    #[inline]
    fn inc_map(
        map: &ShardedMap<ZoneIpKey, Mutex<ZoneIpCountMap>, SHARED_LIMIT_SHARDS>,
        key: ZoneIpKey,
    ) {
        let mut guard = crate::sync_util::lock_tolerant(map.shard_for(&key).get());
        let entry = guard.entry(key).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    #[inline]
    fn dec_map(
        map: &ShardedMap<ZoneIpKey, Mutex<ZoneIpCountMap>, SHARED_LIMIT_SHARDS>,
        key: ZoneIpKey,
    ) {
        let mut guard = crate::sync_util::lock_tolerant(map.shard_for(&key).get());
        if let Some(entry) = guard.get_mut(&key) {
            *entry = entry.saturating_sub(1);
            if *entry == 0 {
                guard.remove(&key);
            }
        }
    }

    /// Record one forward `SyncImport`/`SyncLiveness` session in the shared table.
    #[inline]
    pub(crate) fn inc(&self, ingress_zone: u32, src_ip: IpAddr, dst_ip: IpAddr) {
        Self::inc_map(&self.src_counts, (ingress_zone, src_ip));
        Self::inc_map(&self.dst_counts, (ingress_zone, dst_ip));
        self.total_entries.get().fetch_add(1, Ordering::AcqRel);
    }

    /// Remove one forward `SyncImport`/`SyncLiveness` session from the shared table.
    #[inline]
    pub(crate) fn dec(&self, ingress_zone: u32, src_ip: IpAddr, dst_ip: IpAddr) {
        Self::dec_map(&self.src_counts, (ingress_zone, src_ip));
        Self::dec_map(&self.dst_counts, (ingress_zone, dst_ip));
        let _ = self
            .total_entries
            .get()
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(1))
            });
    }

    /// Clear all 64 shards (called only while all primary session shards are locked).
    pub(crate) fn clear(&self) {
        for idx in 0..SHARED_LIMIT_SHARDS {
            crate::sync_util::lock_tolerant(self.src_counts.shard_at(idx).get()).clear();
            crate::sync_util::lock_tolerant(self.dst_counts.shard_at(idx).get()).clear();
        }
        self.total_entries.get().store(0, Ordering::Release);
    }

    /// Worker's share of live shared `SyncImport` sessions for `(ingress_zone, src_ip)`.
    #[inline]
    pub(crate) fn src_count_for_worker(
        &self,
        ingress_zone: u32,
        ip: IpAddr,
        shard_index: u32,
        shard_width: u32,
    ) -> u32 {
        if self.total_entries() == 0 {
            return 0;
        }
        let key = (ingress_zone, ip);
        let total = {
            let guard = crate::sync_util::lock_tolerant(self.src_counts.shard_for(&key).get());
            guard.get(&key).copied().unwrap_or(0)
        };
        partition_worker_share(total, shard_index, shard_width)
    }

    /// Worker's share of live shared `SyncImport` sessions for `(ingress_zone, dst_ip)`.
    #[inline]
    pub(crate) fn dst_count_for_worker(
        &self,
        ingress_zone: u32,
        ip: IpAddr,
        shard_index: u32,
        shard_width: u32,
    ) -> u32 {
        if self.total_entries() == 0 {
            return 0;
        }
        let key = (ingress_zone, ip);
        let total = {
            let guard = crate::sync_util::lock_tolerant(self.dst_counts.shard_for(&key).get());
            guard.get(&key).copied().unwrap_or(0)
        };
        partition_worker_share(total, shard_index, shard_width)
    }
}

impl super::SessionTable {
    /// #20306: attach the shared `SyncImport` quota index so idle inherited
    /// sessions count toward per-source/per-destination limits before lazy
    /// materialization.
    pub(crate) fn set_shared_sync_import_limits(
        &mut self,
        limits: std::sync::Arc<SharedSyncImportLimitIndex>,
    ) {
        self.shared_sync_import_limits = Some(limits);
        self.rebuild_session_limit_counts();
    }

    #[inline]
    pub(crate) fn is_inherited_sync_origin(origin: super::SessionOrigin) -> bool {
        matches!(
            origin,
            super::SessionOrigin::SyncImport
                | super::SessionOrigin::SyncLiveness
                | super::SessionOrigin::SharedMaterialize
        )
    }

    pub(super) fn rebuild_session_limit_counts(&mut self) {
        let mut src: Vec<(u32, IpAddr, IpAddr, bool)> = Vec::new();
        for (key, handle) in &self.key_to_handle {
            if let Some(record) = self.entries.get(*handle as usize)
                && self.session_limit_counted(
                    key,
                    record.entry.origin,
                    record.entry.metadata.is_reverse,
                )
            {
                src.push((
                    record.entry.metadata.ingress_zone,
                    key.src_ip,
                    key.dst_ip,
                    Self::is_inherited_sync_origin(record.entry.origin),
                ));
            }
        }
        self.session_limit_src_counts.clear();
        self.session_limit_dst_counts.clear();
        self.local_inherited_src_counts.clear();
        self.local_inherited_dst_counts.clear();
        for (zone, sip, dip, inherited) in src {
            self.session_limit_inc(zone, sip, dip, inherited);
        }
    }

    /// #2134/#10985/#20306: non-mutating read of the live count for one source
    /// IP within an ingress zone, including this worker's unmaterialized share
    /// of failover-inherited `SyncImport` rows in `ShardedSharedSessions`.
    #[inline]
    pub fn session_limit_src_count(&self, ingress_zone: u32, ip: IpAddr) -> u32 {
        let local = self
            .session_limit_src_counts
            .get(&(ingress_zone, ip))
            .copied()
            .unwrap_or(0)
            .saturating_add(
                self.session_limit_src_reserved_counts
                    .get(&(ingress_zone, ip))
                    .copied()
                    .unwrap_or(0),
            );
        let unmaterialized = self
            .shared_sync_import_limits
            .as_deref()
            .map_or(0, |shared| {
                let share = shared.src_count_for_worker(
                    ingress_zone,
                    ip,
                    self.session_limit_shard_index,
                    self.session_limit_shard_width,
                );
                let local_inherited = self
                    .local_inherited_src_counts
                    .get(&(ingress_zone, ip))
                    .copied()
                    .unwrap_or(0);
                share.saturating_sub(local_inherited)
            });
        local.saturating_add(unmaterialized)
    }

    /// #2134/#10985/#20306: non-mutating read of the live count for one
    /// destination IP within an ingress zone. Mirror of [`session_limit_src_count`].
    #[inline]
    pub fn session_limit_dst_count(&self, ingress_zone: u32, ip: IpAddr) -> u32 {
        let local = self
            .session_limit_dst_counts
            .get(&(ingress_zone, ip))
            .copied()
            .unwrap_or(0)
            .saturating_add(
                self.session_limit_dst_reserved_counts
                    .get(&(ingress_zone, ip))
                    .copied()
                    .unwrap_or(0),
            );
        let unmaterialized = if self.session_limit_active {
            self.shared_sync_import_limits
                .as_deref()
                .map_or(0, |shared| {
                    let share = shared.dst_count_for_worker(
                        ingress_zone,
                        ip,
                        self.session_limit_shard_index,
                        self.session_limit_shard_width,
                    );
                    let local_inherited = self
                        .local_inherited_dst_counts
                        .get(&(ingress_zone, ip))
                        .copied()
                        .unwrap_or(0);
                    share.saturating_sub(local_inherited)
                })
        } else {
            0
        };
        local.saturating_add(unmaterialized)
    }

    #[inline]
    pub(super) fn session_limit_inc(
        &mut self,
        ingress_zone: u32,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        inherited: bool,
    ) {
        let c = self
            .session_limit_src_counts
            .entry((ingress_zone, src_ip))
            .or_insert(0);
        *c = c.saturating_add(1);
        if inherited {
            let ic = self
                .local_inherited_src_counts
                .entry((ingress_zone, src_ip))
                .or_insert(0);
            *ic = ic.saturating_add(1);
        }
        if !self.session_limit_active {
            return;
        }
        let c = self
            .session_limit_dst_counts
            .entry((ingress_zone, dst_ip))
            .or_insert(0);
        *c = c.saturating_add(1);
        if inherited {
            let ic = self
                .local_inherited_dst_counts
                .entry((ingress_zone, dst_ip))
                .or_insert(0);
            *ic = ic.saturating_add(1);
        }
    }

    #[inline]
    pub(super) fn session_limit_dec(
        &mut self,
        ingress_zone: u32,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        inherited: bool,
    ) {
        let src_key = (ingress_zone, src_ip);
        if let Some(c) = self.session_limit_src_counts.get_mut(&src_key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.session_limit_src_counts.remove(&src_key);
            }
        } else {
            #[cfg(test)]
            {
                self.session_limit_dec_underflows =
                    self.session_limit_dec_underflows.saturating_add(1);
            }
        }
        if inherited && let Some(ic) = self.local_inherited_src_counts.get_mut(&src_key) {
            *ic = ic.saturating_sub(1);
            if *ic == 0 {
                self.local_inherited_src_counts.remove(&src_key);
            }
        }
        if !self.session_limit_active {
            return;
        }
        let dst_key = (ingress_zone, dst_ip);
        if let Some(c) = self.session_limit_dst_counts.get_mut(&dst_key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.session_limit_dst_counts.remove(&dst_key);
            }
        }
        if inherited && let Some(ic) = self.local_inherited_dst_counts.get_mut(&dst_key) {
            *ic = ic.saturating_sub(1);
            if *ic == 0 {
                self.local_inherited_dst_counts.remove(&dst_key);
            }
        }
    }
}
