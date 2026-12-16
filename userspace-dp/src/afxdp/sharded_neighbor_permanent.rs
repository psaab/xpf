//! #19587: config-driven static ARP/ND permanent neighbor installation and
//! reconciliation on `ShardedNeighborMap`.

use super::{NeighborEntry, NeighborRecord, NUM_SHARDS, ShardedNeighborMap, shard_idx};
use crate::afxdp::FastSet;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

impl ShardedNeighborMap {
    /// #19587: install a permanent static ARP/ND entry immune to aging/GC sweeps
    /// and dynamic ARP/NDP/RX overwrites.
    pub(crate) fn insert_permanent(&self, key: (i32, IpAddr), val: NeighborEntry) {
        let idx = shard_idx(&key);
        let mut shard = self.lock_shard(idx);
        let changed = shard.get(&key).is_some_and(|prev| prev.entry != val);
        shard.insert(key, NeighborRecord::permanent(val));
        drop(shard);
        self.clear_verified_dropped_mac(&key);
        if changed {
            self.bump_shard_epoch(idx);
        }
        self.insert_generation.fetch_add(1, Ordering::Release);
    }

    /// #19587: atomically reconcile the set of config-driven permanent static
    /// ARP/ND neighbors across all shards (removing stale permanent rows no
    /// longer configured and installing/updating current permanent rows).
    pub(crate) fn sync_permanent_neighbors(&self, entries: &[(i32, IpAddr, NeighborEntry)]) {
        let desired: FastSet<(i32, IpAddr)> =
            entries.iter().map(|(ifindex, ip, _)| (*ifindex, *ip)).collect();
        let mut installed_any = false;
        self.with_all_shards(|bulk| {
            let mut changed_shards = [false; NUM_SHARDS];
            for idx in 0..NUM_SHARDS {
                let mut to_remove = Vec::new();
                for (key, rec) in bulk.guards[idx].iter() {
                    if rec.is_permanent() && !desired.contains(key) {
                        to_remove.push(*key);
                    }
                }
                for key in to_remove {
                    bulk.guards[idx].remove(&key);
                    changed_shards[idx] = true;
                }
            }
            for &(ifindex, ip, entry) in entries {
                let key = (ifindex, ip);
                let idx = shard_idx(&key);
                let prior = bulk.guards[idx].get(&key).copied();
                if prior.is_some_and(|p| p.entry != entry) {
                    changed_shards[idx] = true;
                }
                if !prior.is_some_and(|p| p.is_permanent() && p.entry == entry) {
                    bulk.guards[idx].insert(key, NeighborRecord::permanent(entry));
                    installed_any = true;
                }
            }
            for (shard, &changed) in changed_shards.iter().enumerate() {
                if changed {
                    self.bump_shard_epoch(shard);
                }
            }
        });
        self.bump_insert_generation_9071(installed_any);
        self.clear_verified_dropped_macs_batch(
            entries.iter().map(|(ifindex, ip, _)| (*ifindex, *ip)),
        );
    }

    pub(crate) fn is_permanent(&self, key: &(i32, IpAddr)) -> bool {
        self.lock_shard(shard_idx(key))
            .get(key)
            .is_some_and(|r| r.is_permanent())
    }
}
