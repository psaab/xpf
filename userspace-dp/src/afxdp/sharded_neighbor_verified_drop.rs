//! #20078: verified-dead held-MAC tombstone tracking for non-permanent static
//! forwarding rows.
//!
//! When `#19231` held-MAC verification proves a non-permanent held MAC `G` is
//! genuinely dead after the 5 s verification window, `sweep_refused_probe_verifications`
//! removes `G` from `dynamic_neighbors` and triggers fresh resolution (`G2`),
//! while `forwarding.neighbors` still holds the manager-installed static row `G`
//! (and Go's unchanged-snapshot gate will not re-push `G2`). Recording `(key, G)`
//! here lets `lookup_neighbor_entry`, `pending_neighbor_mac`, and
//! `fenced_neighbor_mac` bypass the proven-dead non-permanent static row with
//! **zero locks on the AF_XDP fast path** (`has_verified_drops` atomic fast-skip
//! plus lock-free `ArcSwap` RCU lookup) and immediately converge to
//! `dynamic_neighbors` (`G2`) while keeping permanent static ARP/ND rows strictly
//! authoritative.

use super::{FastMap, NeighborEntry, NeighborRecord, ShardedNeighborMap, shard_idx};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Bound the tombstone table so an attacker cannot grow it unboundedly even
/// under sustained neighbor churn.
const MAX_VERIFIED_DROPPED_MACS: usize = 4096;

impl ShardedNeighborMap {
    /// Record that `dead_mac` for `key` failed active held-MAC verification
    /// and was evicted from `dynamic_neighbors`. Bumps the shard epoch so any
    /// flow-cache entry referencing `dead_mac` re-resolves immediately.
    pub(crate) fn record_verified_dropped_mac(&self, key: (i32, IpAddr), dead_mac: [u8; 6]) {
        {
            let _guard = self
                .verified_dropped_write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut next = (**self.verified_dropped_macs.load()).clone();
            if next.len() >= MAX_VERIFIED_DROPPED_MACS && !next.contains_key(&key) {
                if let Some(&evict_key) = next.keys().next() {
                    next.remove(&evict_key);
                }
            }
            next.insert(key, dead_mac);
            let len = next.len();
            self.verified_dropped_macs.store(Arc::new(next));
            self.has_verified_drops.store(len, Ordering::Release);
        }
        self.bump_shard_epoch(shard_idx(&key));
        self.insert_generation.fetch_add(1, Ordering::Release);
    }

    /// Returns `true` iff `mac` for `key` was proven dead by active held-MAC
    /// verification. 100% lock-free on the AF_XDP fast path: single `Acquire`
    /// load when empty, wait-free `ArcSwap` RCU lookup when non-empty.
    #[inline]
    pub(crate) fn is_verified_dropped_mac(&self, key: &(i32, IpAddr), mac: [u8; 6]) -> bool {
        if self.has_verified_drops.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.verified_dropped_macs.load().get(key).copied() == Some(mac)
    }

    /// Clear any verified-dropped tombstone for `key` unconditionally (e.g.
    /// when a manager/snapshot update replaces or restores the static row for
    /// `key`). Lock-free fast-skip when empty or key absent.
    #[inline]
    pub(crate) fn clear_verified_dropped_mac(&self, key: &(i32, IpAddr)) {
        if self.has_verified_drops.load(Ordering::Acquire) == 0 {
            return;
        }
        if !self.verified_dropped_macs.load().contains_key(key) {
            return;
        }
        let _guard = self
            .verified_dropped_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur = self.verified_dropped_macs.load();
        if !cur.contains_key(key) {
            return;
        }
        let mut next = (**cur).clone();
        next.remove(key);
        let len = next.len();
        self.verified_dropped_macs.store(Arc::new(next));
        self.has_verified_drops.store(len, Ordering::Release);
    }

    /// Clear a verified-dropped tombstone for `key` ONLY if its recorded dead
    /// MAC matches `confirmed_mac`. This lets RX / XSK / netlink / authoritative
    /// confirmations of `dead_mac` restore `dead_mac` immediately without
    /// prematurely clearing the tombstone when `dynamic_neighbors` learns the
    /// replacement MAC `G2` ahead of a Go static-row re-push.
    #[inline]
    pub(crate) fn clear_verified_dropped_mac_if_matching(
        &self,
        key: &(i32, IpAddr),
        confirmed_mac: [u8; 6],
    ) {
        if self.has_verified_drops.load(Ordering::Acquire) == 0 {
            return;
        }
        if self.verified_dropped_macs.load().get(key).copied() != Some(confirmed_mac) {
            return;
        }
        let _guard = self
            .verified_dropped_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur = self.verified_dropped_macs.load();
        if cur.get(key).copied() != Some(confirmed_mac) {
            return;
        }
        let mut next = (**cur).clone();
        next.remove(key);
        let len = next.len();
        self.verified_dropped_macs.store(Arc::new(next));
        self.has_verified_drops.store(len, Ordering::Release);
    }

    /// Batch-clear verified-dropped tombstones for a set of keys updated or
    /// restored by a manager or permanent-neighbor sync. Lock-free fast-skip
    /// when empty or none of the keys are tombstoned.
    pub(crate) fn clear_verified_dropped_macs_batch<I>(&self, keys: I)
    where
        I: IntoIterator<Item = (i32, IpAddr)>,
    {
        if self.has_verified_drops.load(Ordering::Acquire) == 0 {
            return;
        }
        let cur_probe = self.verified_dropped_macs.load();
        let to_clear: Vec<(i32, IpAddr)> = keys
            .into_iter()
            .filter(|k| cur_probe.contains_key(k))
            .collect();
        if to_clear.is_empty() {
            return;
        }
        let _guard = self
            .verified_dropped_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur = self.verified_dropped_macs.load();
        let mut next = (**cur).clone();
        let mut removed = false;
        for key in to_clear {
            if next.remove(&key).is_some() {
                removed = true;
            }
        }
        if removed {
            let len = next.len();
            self.verified_dropped_macs.store(Arc::new(next));
            self.has_verified_drops.store(len, Ordering::Release);
        }
    }

    /// Clear all verified-dropped tombstones (called on full reconcile teardown).
    pub(crate) fn clear_all_verified_dropped_macs(&self) {
        if self.has_verified_drops.load(Ordering::Acquire) == 0 {
            return;
        }
        let _guard = self
            .verified_dropped_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.verified_dropped_macs
            .store(Arc::new(FastMap::default()));
        self.has_verified_drops.store(0, Ordering::Release);
    }

    /// #20081: re-seed `dynamic_neighbors` from held `forwarding.neighbors`
    /// bindings after full reconcile teardown and BEFORE the restarted neighbor
    /// monitor executes its initial `RTM_GETNEIGH` dump. Without this seed, the
    /// emptied dynamic map accepts a spoofed kernel MAC `A` as a first-learn
    /// locally confirmed entry during the dump, allowing subsequent updates to
    /// launder `A` past the `#13951`/`#16555` fence.
    pub(crate) fn seed_held_neighbors_if_absent(
        &self,
        entries: &[(i32, IpAddr, NeighborEntry, bool)],
    ) {
        if entries.is_empty() {
            return;
        }
        self.with_all_shards(|bulk| {
            for &(ifindex, ip, entry, permanent) in entries {
                let key = (ifindex, ip);
                let idx = shard_idx(&key);
                if permanent {
                    bulk.guards[idx].insert(key, NeighborRecord::permanent(entry));
                } else {
                    bulk.guards[idx]
                        .entry(key)
                        .or_insert_with(|| NeighborRecord::authoritative(entry));
                }
            }
        });
    }
}
