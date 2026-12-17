//! Per-domain limits synchronization and indexed domain retention for
//! [`ShardedL2Fib`] (#20785).

use super::{DEFAULT_MAC_AGING_NS, DEFAULT_MAC_TABLE_SIZE, DomainLimitsEntry, ShardedL2Fib};
use rustc_hash::FxHashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

impl ShardedL2Fib {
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
        #[cfg(test)]
        self.limits_map_publications_for_test
            .fetch_add(1, Ordering::Relaxed);
    }

    /// #20785: batch-synchronize per-domain limits in at most ONE replacement
    /// map publication while preserving retained `Arc<DomainLimitsEntry>`
    /// counters for surviving domains (zero map copies when every domain
    /// already exists in `self.limits`).
    pub(crate) fn sync_domain_limits<I>(&self, domains: I)
    where
        I: IntoIterator<Item = (u16, usize, u64)>,
    {
        self.reconcile_domain_limits(None, domains);
    }

    pub(super) fn ensure_domain_entry(&self, bd_id: u16) -> Arc<DomainLimitsEntry> {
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

    /// #20785: retain FDB entries and reconcile the per-domain limits map in
    /// one pass using an already-indexed domain map (`L2State::domain_by_id`),
    /// doing one O(1) membership check per occupied row and at most ONE
    /// limits-map publication while preserving retained `Arc<DomainLimitsEntry>`
    /// counters for surviving domains.
    pub(crate) fn retain_domains_and_sync_limits<I>(
        &self,
        valid_bds: &FxHashMap<u16, u16>,
        domains: I,
    ) -> usize
    where
        I: IntoIterator<Item = (u16, usize, u64)>,
    {
        let limits_map = self.limits.load();
        let mut removed = 0;
        for shard in self.shards.iter() {
            let mut guard = shard.lock.write().unwrap_or_else(|e| e.into_inner());
            let delta = guard.delete_where(&limits_map, |s| {
                let bd = (s.key >> 48) as u16;
                #[cfg(test)]
                self.retain_membership_checks_for_test
                    .fetch_add(1, Ordering::Relaxed);
                !valid_bds.contains_key(&bd)
            });
            if delta > 0 {
                self.bump_mut_epoch();
                removed += delta;
            }
        }
        self.reconcile_domain_limits(Some(valid_bds), domains);
        removed
    }

    fn reconcile_domain_limits<I>(
        &self,
        retain_bds: Option<&FxHashMap<u16, u16>>,
        domains: I,
    ) where
        I: IntoIterator<Item = (u16, usize, u64)>,
    {
        let _mu = self.limits_write_mu.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.limits.load();
        let mut next: Option<FxHashMap<u16, Arc<DomainLimitsEntry>>> = match retain_bds {
            Some(valid) if cur.keys().any(|bd| !valid.contains_key(bd)) => {
                let mut retained =
                    FxHashMap::with_capacity_and_hasher(valid.len(), Default::default());
                for (&bd, entry) in cur.iter() {
                    if valid.contains_key(&bd) {
                        retained.insert(bd, Arc::clone(entry));
                    }
                }
                Some(retained)
            }
            _ => None,
        };
        for (bd_id, max_entries, aging_ns) in domains {
            if bd_id == 0 {
                continue;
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
            if let Some(existing) = cur.get(&bd_id) {
                existing.max_entries.store(clamped_max, Ordering::Relaxed);
                existing.aging_ns.store(effective_aging, Ordering::Relaxed);
            } else {
                let map = next.get_or_insert_with(|| {
                    let cap = retain_bds.map_or(cur.len(), |v| cur.len().max(v.len()));
                    let mut cloned = FxHashMap::with_capacity_and_hasher(cap, Default::default());
                    for (&bd, entry) in cur.iter() {
                        cloned.insert(bd, Arc::clone(entry));
                    }
                    cloned
                });
                map.entry(bd_id)
                    .and_modify(|existing| {
                        existing.max_entries.store(clamped_max, Ordering::Relaxed);
                        existing.aging_ns.store(effective_aging, Ordering::Relaxed);
                    })
                    .or_insert_with(|| Arc::new(DomainLimitsEntry::new(max_entries, aging_ns)));
            }
        }
        if let Some(map) = next {
            self.limits.store(Arc::new(map));
            #[cfg(test)]
            self.limits_map_publications_for_test
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}
