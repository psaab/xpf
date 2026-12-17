//! Per-pool-address PBA block grid (`PbaAddrGrid`) with lock-free O(1)
//! full-grid / hold-down-expiry summary (#20162), generation-monotonic
//! hold-down reclaim (#20017), HA promotion (#20016), and geometry-change
//! quarantine (#20018).

use super::*;

/// Maximum stored `until_ns` for any `HoldDown`/`Quarantined` slot so it never
/// collides with the `u64::MAX` sentinel ("all slots Owned") in `full_until_ns` (#20162).
pub(in crate::nat::allocator) const MAX_HOLD_DOWN_UNTIL_NS: u64 = u64::MAX - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::nat::allocator) enum GridSlotState {
    Free,
    Owned(PbaSubscriberKey),
    HoldDown {
        prev_owner: PbaSubscriberKey,
        until_ns: u64,
        /// True when installed via HA import and not yet promoted on RG activation (#20017).
        imported: bool,
    },
    /// #20018: non-reclaimable geometry-change quarantine blocking ALL
    /// subscribers until `until_ns` expires. Never belongs to a single
    /// subscriber shard and never emits a duplicate `BlockFree`.
    Quarantined {
        until_ns: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::nat::allocator) enum ClaimedSlotPrev {
    Fresh,
    ReclaimedOwn,
    ReclaimedQuarantine,
    StolenExpired {
        prev_owner: PbaSubscriberKey,
        lo: u16,
        hi: u16,
        imported: bool,
    },
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PbaGridSlot {
    pub(super) state: GridSlotState,
    pub(super) generation: u64,
}

#[derive(Debug)]
pub(super) struct PbaAddrGridInner {
    pub(super) slots: Vec<PbaGridSlot>,
    cursor: usize,
    pub(super) owned_count: usize,
    pub(super) quarantined_count: usize,
    min_hold_down_until_ns: u64,
    /// Multiplicity of `HoldDown`/`Quarantined` slots tied at
    /// `min_hold_down_until_ns` (#20905) so refreshing or advancing tied
    /// hold-down deadlines never rescans the entire grid per slot.
    min_hold_down_count: usize,
}

impl PbaAddrGridInner {
    #[inline]
    fn record_quarantine_add(&mut self, until_ns: u64) {
        self.quarantined_count += 1;
        if until_ns < self.min_hold_down_until_ns {
            self.min_hold_down_until_ns = until_ns;
            self.min_hold_down_count = 1;
        } else if until_ns == self.min_hold_down_until_ns {
            self.min_hold_down_count += 1;
        }
    }

    /// Returns `true` iff removing `until_ns` exhausted the last tied minimum
    /// while other quarantined slots remain, requiring a full recompute scan.
    #[inline]
    fn record_quarantine_remove(&mut self, until_ns: u64) -> bool {
        self.quarantined_count = self.quarantined_count.saturating_sub(1);
        if self.quarantined_count == 0 {
            self.min_hold_down_until_ns = u64::MAX;
            self.min_hold_down_count = 0;
            false
        } else if until_ns == self.min_hold_down_until_ns {
            self.min_hold_down_count = self.min_hold_down_count.saturating_sub(1);
            self.min_hold_down_count == 0
        } else {
            until_ns < self.min_hold_down_until_ns
        }
    }

    /// Update minimum tracking in place when a quarantined slot's deadline
    /// changes from `old_until` to `new_until` (#20905). Returns `true` iff a
    /// full recompute scan is required.
    #[inline]
    fn replace_quarantine_deadline(&mut self, old_until: u64, new_until: u64) -> bool {
        if new_until == old_until {
            return false;
        }
        if new_until < self.min_hold_down_until_ns {
            self.min_hold_down_until_ns = new_until;
            self.min_hold_down_count = 1;
            return false;
        }
        if new_until == self.min_hold_down_until_ns {
            // Since new_until != old_until and old_until >= min, old_until > min.
            self.min_hold_down_count += 1;
            return false;
        }
        // new_until > min_hold_down_until_ns: only removing the last minimum requires a scan.
        if old_until == self.min_hold_down_until_ns {
            self.min_hold_down_count = self.min_hold_down_count.saturating_sub(1);
            self.min_hold_down_count == 0
        } else {
            old_until < self.min_hold_down_until_ns
        }
    }
}

/// Per-pool-address block grid (locked only when allocating/releasing/sweeping a block,
/// never on per-packet port allocation inside an already-owned block).
#[derive(Debug)]
#[repr(align(64))]
pub(in crate::nat::allocator) struct PbaAddrGrid {
    port_low: u16,
    block_size: u16,
    /// #20162: lock-free full-grid summary: 0 = free slot available, `u64::MAX`
    /// = every slot is Owned, `1..u64::MAX` = zero Free slots and earliest
    /// HoldDown expiry timestamp.
    full_until_ns: AtomicU64,
    #[cfg(test)]
    claim_slot_visits: AtomicU64,
    #[cfg(test)]
    min_hold_down_recomputes: AtomicU64,
    #[cfg(test)]
    min_hold_down_scan_visits: AtomicU64,
    pub(super) inner: Mutex<PbaAddrGridInner>,
}

const _: () = assert!(std::mem::align_of::<PbaAddrGrid>() == 64);

impl PbaAddrGrid {
    pub(in crate::nat::allocator) fn new(port_low: u16, port_high: u16, block_size: u16) -> Self {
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
            full_until_ns: AtomicU64::new(if num_blocks == 0 { u64::MAX } else { 0 }),
            #[cfg(test)]
            claim_slot_visits: AtomicU64::new(0),
            #[cfg(test)]
            min_hold_down_recomputes: AtomicU64::new(0),
            #[cfg(test)]
            min_hold_down_scan_visits: AtomicU64::new(0),
            inner: Mutex::new(PbaAddrGridInner {
                slots,
                cursor: 0,
                owned_count: 0,
                quarantined_count: 0,
                min_hold_down_until_ns: u64::MAX,
                min_hold_down_count: 0,
            }),
        }
    }

    #[cfg(test)]
    pub(super) fn claim_slot_visits(&self) -> u64 {
        self.claim_slot_visits.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn min_hold_down_recomputes(&self) -> u64 {
        self.min_hold_down_recomputes.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn min_hold_down_scan_visits(&self) -> u64 {
        self.min_hold_down_scan_visits.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn full_until_ns_raw(&self) -> u64 {
        self.full_until_ns.load(Ordering::Acquire)
    }

    #[inline]
    fn recompute_min_hold_down(&self, g: &mut PbaAddrGridInner) {
        if g.quarantined_count == 0 {
            g.min_hold_down_until_ns = u64::MAX;
            g.min_hold_down_count = 0;
            return;
        }
        #[cfg(test)]
        self.min_hold_down_recomputes.fetch_add(1, Ordering::Relaxed);
        let mut min_until = u64::MAX;
        let mut min_count = 0usize;
        for slot in &g.slots {
            #[cfg(test)]
            self.min_hold_down_scan_visits
                .fetch_add(1, Ordering::Relaxed);
            match slot.state {
                GridSlotState::HoldDown { until_ns, .. }
                | GridSlotState::Quarantined { until_ns } => {
                    if until_ns < min_until {
                        min_until = until_ns;
                        min_count = 1;
                    } else if until_ns == min_until {
                        min_count += 1;
                    }
                }
                GridSlotState::Free | GridSlotState::Owned(_) => {}
            }
        }
        g.min_hold_down_until_ns = min_until;
        g.min_hold_down_count = min_count;
    }

    #[inline]
    fn refresh_full_hint(&self, g: &PbaAddrGridInner) {
        let n = g.slots.len();
        let hint = if n == 0 || (g.owned_count == n && g.quarantined_count == 0) {
            u64::MAX
        } else if g.owned_count + g.quarantined_count < n || g.min_hold_down_until_ns == 0 {
            0
        } else {
            g.min_hold_down_until_ns.min(MAX_HOLD_DOWN_UNTIL_NS)
        };
        self.full_until_ns.store(hint, Ordering::Release);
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

    pub(super) fn block_index_for_range(&self, port_low: u16, port_high: u16) -> Option<usize> {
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
    pub(super) fn is_port_owned_by_other(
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
                ..
            } => now_ns < until_ns && Some(prev_owner) != requester,
            GridSlotState::Quarantined { until_ns } => now_ns < until_ns,
        }
    }

    /// Claim one free (or expired hold-down / expired quarantine) block slot
    /// that has zero occupied ports in `occupancy` (preserving coexistence with
    /// `#19582` PCP pins). Uses `full_until_ns` for a lock-free O(1) fast
    /// rejection when no slot is claimable (#20162).
    pub(in crate::nat::allocator) fn claim_block(
        &self,
        owner: PbaSubscriberKey,
        owner_has_hold_down: bool,
        occupancy: &AddressOccupancy,
        now_ns: u64,
        next_gen: &CacheAlignedAtomicU64,
    ) -> Option<(usize, u16, u16, u64, ClaimedSlotPrev)> {
        let full_until = self.full_until_ns.load(Ordering::Acquire);
        if full_until == u64::MAX || (!owner_has_hold_down && now_ns < full_until) {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let n = g.slots.len();
        if n == 0
            || (g.owned_count == n && g.quarantined_count == 0)
            || (!owner_has_hold_down
                && g.owned_count + g.quarantined_count == n
                && now_ns < g.min_hold_down_until_ns)
        {
            return None;
        }
        let start = g.cursor % n;
        for off in 0..n {
            #[cfg(test)]
            self.claim_slot_visits.fetch_add(1, Ordering::Relaxed);
            let idx = (start + off) % n;
            let (lo, hi) = self.block_range(idx);
            let (prev_kind, prev_until) = match g.slots[idx].state {
                GridSlotState::Free => (ClaimedSlotPrev::Fresh, None),
                GridSlotState::Owned(_) => continue,
                GridSlotState::HoldDown {
                    prev_owner,
                    until_ns,
                    imported,
                } => {
                    if prev_owner != owner && now_ns < until_ns {
                        continue;
                    }
                    let kind = if prev_owner == owner {
                        ClaimedSlotPrev::ReclaimedOwn
                    } else {
                        ClaimedSlotPrev::StolenExpired {
                            prev_owner,
                            lo,
                            hi,
                            imported,
                        }
                    };
                    (kind, Some(until_ns))
                }
                GridSlotState::Quarantined { until_ns } => {
                    if now_ns < until_ns {
                        continue;
                    }
                    (ClaimedSlotPrev::ReclaimedQuarantine, Some(until_ns))
                }
            };
            if any_occupied_in_range(occupancy, lo, hi) {
                continue;
            }
            let blk_gen = next_gen.fetch_add(1, Ordering::Relaxed) + 1;
            let need_recompute = match prev_until {
                Some(until_ns) => g.record_quarantine_remove(until_ns),
                None => false,
            };
            g.slots[idx] = PbaGridSlot {
                state: GridSlotState::Owned(owner),
                generation: blk_gen,
            };
            g.owned_count += 1;
            if need_recompute {
                self.recompute_min_hold_down(&mut g);
            }
            self.refresh_full_hint(&g);
            g.cursor = (idx + 1) % n;
            return Some((idx, lo, hi, blk_gen, prev_kind));
        }
        None
    }

    /// Transition an `Owned(owner)` slot to `HoldDown` (or `Free` when
    /// `hold_down_ns == 0`). When `imported == true` (standby block, #20017),
    /// preserves the peer's generation floor and `imported: true` flag without
    /// bumping `next_gen`.
    pub(in crate::nat::allocator) fn transition_to_hold_down(
        &self,
        block_idx: usize,
        owner: PbaSubscriberKey,
        hold_down_ns: u64,
        now_ns: u64,
        imported: bool,
        next_gen: &CacheAlignedAtomicU64,
    ) -> Option<(u64, bool)> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if block_idx >= g.slots.len() || g.slots[block_idx].state != GridSlotState::Owned(owner) {
            return None;
        }
        let blk_gen = if imported {
            g.slots[block_idx].generation
        } else {
            next_gen.fetch_add(1, Ordering::Relaxed) + 1
        };
        g.owned_count = g.owned_count.saturating_sub(1);
        if hold_down_ns == 0 {
            g.slots[block_idx].state = GridSlotState::Free;
            g.slots[block_idx].generation = blk_gen;
            self.refresh_full_hint(&g);
            Some((blk_gen, true))
        } else {
            let until_ns = now_ns
                .saturating_add(hold_down_ns)
                .min(MAX_HOLD_DOWN_UNTIL_NS);
            g.slots[block_idx].state = GridSlotState::HoldDown {
                prev_owner: owner,
                until_ns,
                imported,
            };
            g.slots[block_idx].generation = blk_gen;
            g.record_quarantine_add(until_ns);
            self.refresh_full_hint(&g);
            Some((blk_gen, false))
        }
    }

    /// #20017: reactivate an HA-imported hold-down block on standby when a
    /// synced flow arrives before the primary's ACTIVE PBA lease record,
    /// preserving the peer's generation without bumping `next_gen`.
    pub(super) fn reactivate_imported_hold_down(
        &self,
        block_idx: usize,
        owner: PbaSubscriberKey,
    ) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if block_idx >= g.slots.len() {
            return false;
        }
        match g.slots[block_idx].state {
            GridSlotState::HoldDown {
                prev_owner,
                until_ns,
                imported: true,
            } if prev_owner == owner => {
                g.slots[block_idx].state = GridSlotState::Owned(owner);
                g.owned_count += 1;
                if g.record_quarantine_remove(until_ns) {
                    self.recompute_min_hold_down(&mut g);
                }
                self.refresh_full_hint(&g);
                true
            }
            _ => false,
        }
    }

    /// #20017: reclaiming an own hold-down block MUST allocate and store a fresh
    /// generation so subsequent ACTIVE snapshots always outrank peer hold-down expiry.
    pub(super) fn reclaim_hold_down(
        &self,
        block_idx: usize,
        owner: PbaSubscriberKey,
        next_gen: &CacheAlignedAtomicU64,
    ) -> Option<u64> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if block_idx >= g.slots.len() {
            return None;
        }
        match g.slots[block_idx].state {
            GridSlotState::HoldDown {
                prev_owner,
                until_ns,
                ..
            } if prev_owner == owner => {
                let blk_gen = next_gen.fetch_add(1, Ordering::Relaxed) + 1;
                g.slots[block_idx].state = GridSlotState::Owned(owner);
                g.slots[block_idx].generation = blk_gen;
                g.owned_count += 1;
                if g.record_quarantine_remove(until_ns) {
                    self.recompute_min_hold_down(&mut g);
                }
                self.refresh_full_hint(&g);
                Some(blk_gen)
            }
            _ => None,
        }
    }

    pub(super) fn release_expired_hold_down(
        &self,
        now_ns: u64,
        next_gen: &CacheAlignedAtomicU64,
    ) -> Vec<(PbaSubscriberKey, usize, u16, u16, bool)> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.quarantined_count == 0 || now_ns < g.min_hold_down_until_ns {
            return Vec::new();
        }
        let mut freed = Vec::new();
        let mut any_changed = false;
        for idx in 0..g.slots.len() {
            match g.slots[idx].state {
                GridSlotState::HoldDown {
                    prev_owner,
                    until_ns,
                    imported,
                } if now_ns >= until_ns => {
                    // #20017: only locally authoritative hold-down expiries bump
                    // generation; standby expiry of an imported hold-down preserves
                    // the peer's generation floor so a renewed ACTIVE always wins.
                    let gen_val = if imported {
                        g.slots[idx].generation
                    } else {
                        next_gen.fetch_add(1, Ordering::Relaxed) + 1
                    };
                    g.slots[idx] = PbaGridSlot {
                        state: GridSlotState::Free,
                        generation: gen_val,
                    };
                    g.quarantined_count = g.quarantined_count.saturating_sub(1);
                    let (lo, hi) = self.block_range(idx);
                    freed.push((prev_owner, idx, lo, hi, imported));
                    any_changed = true;
                }
                GridSlotState::Quarantined { until_ns } if now_ns >= until_ns => {
                    g.slots[idx].state = GridSlotState::Free;
                    g.quarantined_count = g.quarantined_count.saturating_sub(1);
                    any_changed = true;
                }
                _ => {}
            }
        }
        if any_changed {
            self.recompute_min_hold_down(&mut g);
            self.refresh_full_hint(&g);
        }
        freed
    }

    /// Import a replicated slot. Enforces strict generation ordering (`generation >
    /// slot.generation`, or `generation == slot.generation` only for same-owner
    /// refresh). Returns `Ok(Some(displaced_owner))` if another subscriber's
    /// shard must have `(addr_index, block_idx)` pruned to avoid duplicate ownership.
    pub(super) fn import_slot(
        &self,
        block_idx: usize,
        owner: PbaSubscriberKey,
        generation: u64,
        state: u8,
        hold_down_until_ns: u64,
        imported: bool,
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
            GridSlotState::Free | GridSlotState::Quarantined { .. } => None,
            GridSlotState::Owned(o) => Some(o),
            GridSlotState::HoldDown { prev_owner, .. } => Some(prev_owner),
        };
        if generation < cur.generation {
            return Err(());
        }
        if generation == cur.generation && cur_owner.is_some_and(|o| o != owner) {
            return Err(());
        }
        let (displaced, old_quarantined_until) = match cur.state {
            GridSlotState::Owned(o) => {
                g.owned_count = g.owned_count.saturating_sub(1);
                (if o != owner { Some(o) } else { None }, None)
            }
            GridSlotState::HoldDown {
                prev_owner,
                until_ns,
                ..
            } => (
                if prev_owner != owner {
                    Some(prev_owner)
                } else {
                    None
                },
                Some(until_ns),
            ),
            GridSlotState::Quarantined { until_ns } => (None, Some(until_ns)),
            GridSlotState::Free => (None, None),
        };
        g.slots[block_idx].generation = generation;
        let need_recompute = if state == PBA_STATE_HOLD_DOWN {
            let clamped_until = hold_down_until_ns.min(MAX_HOLD_DOWN_UNTIL_NS);
            g.slots[block_idx].state = GridSlotState::HoldDown {
                prev_owner: owner,
                until_ns: clamped_until,
                imported,
            };
            match old_quarantined_until {
                Some(old_until) => g.replace_quarantine_deadline(old_until, clamped_until),
                None => {
                    g.record_quarantine_add(clamped_until);
                    false
                }
            }
        } else {
            g.slots[block_idx].state = GridSlotState::Owned(owner);
            g.owned_count += 1;
            match old_quarantined_until {
                Some(old_until) => g.record_quarantine_remove(old_until),
                None => false,
            }
        };
        if need_recompute {
            self.recompute_min_hold_down(&mut g);
        }
        self.refresh_full_hint(&g);
        Ok(displaced)
    }

    /// Clear a slot directly to `Free` (used when replacing/pruning imported
    /// state on full-set empty sync flush).
    pub(super) fn clear_imported_slot(
        &self,
        block_idx: usize,
        expected_owner: PbaSubscriberKey,
    ) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if block_idx >= g.slots.len() {
            return false;
        }
        let cleared = match g.slots[block_idx].state {
            GridSlotState::Owned(o) if o == expected_owner => {
                g.owned_count = g.owned_count.saturating_sub(1);
                g.slots[block_idx].state = GridSlotState::Free;
                true
            }
            GridSlotState::HoldDown {
                prev_owner,
                until_ns,
                ..
            } if prev_owner == expected_owner => {
                g.slots[block_idx].state = GridSlotState::Free;
                if g.record_quarantine_remove(until_ns) {
                    self.recompute_min_hold_down(&mut g);
                }
                true
            }
            _ => false,
        };
        if cleared {
            self.refresh_full_hint(&g);
        }
        cleared
    }

    /// #20016: promote imported hold-down slots to locally authoritative on RG activation.
    pub(super) fn promote_imported_slots(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for slot in &mut g.slots {
            if let GridSlotState::HoldDown { imported, .. } = &mut slot.state {
                *imported = false;
            }
        }
    }

    /// #20018: install non-reclaimable geometry-change quarantine on every
    /// new-geometry slot overlapping `[port_low..=port_high]` so NO subscriber
    /// (including any prior owner) can reclaim merged ports before `max(T_i)`
    /// expires. Does not bind to any subscriber shard or emit duplicate `BlockFree`.
    pub(super) fn quarantine_overlapping_range(
        &self,
        port_low: u16,
        port_high: u16,
        until_ns: u64,
    ) {
        let clamped_until = until_ns.min(MAX_HOLD_DOWN_UNTIL_NS);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        let mut need_recompute = false;
        for idx in 0..g.slots.len() {
            let (lo, hi) = self.block_range(idx);
            if hi < port_low || lo > port_high {
                continue;
            }
            match g.slots[idx].state {
                GridSlotState::Free => {
                    g.slots[idx].state = GridSlotState::Quarantined {
                        until_ns: clamped_until,
                    };
                    if need_recompute {
                        g.quarantined_count += 1;
                    } else {
                        g.record_quarantine_add(clamped_until);
                    }
                    changed = true;
                }
                GridSlotState::Quarantined { until_ns: cur_until } => {
                    if clamped_until > cur_until {
                        g.slots[idx].state = GridSlotState::Quarantined {
                            until_ns: clamped_until,
                        };
                        if !need_recompute {
                            need_recompute =
                                g.replace_quarantine_deadline(cur_until, clamped_until);
                        }
                        changed = true;
                    }
                }
                GridSlotState::HoldDown { .. } | GridSlotState::Owned(_) => {}
            }
        }
        if need_recompute {
            self.recompute_min_hold_down(&mut g);
        }
        if changed {
            self.refresh_full_hint(&g);
        }
    }
}
