//! PBA sweep, config-reload reseed, RFC 8158 interim/test logging, HA block
//! lease sync, metrics snapshot, and consistency audit (`impl PbaEngine`, #19581).

use super::*;

impl PbaEngine {
    /// Sweep expired hold-down blocks and idle active blocks past
    /// `active_block_timeout_ns`. Returns number of blocks freed.
    pub(crate) fn sweep_expired(&self, now_ns: u64) -> usize {
        if !self.config.enabled() {
            return 0;
        }
        let mut freed_total = 0usize;
        let mut pending_logs = Vec::new();
        let mut expired_to_prune: Vec<(PbaSubscriberKey, usize, usize)> = Vec::new();

        // 1. Release expired hold-down blocks from per-address grids.
        for (ai, grid) in self.grids.iter().enumerate() {
            let ext_ip = self
                .pool_ips
                .get(ai)
                .copied()
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            for (prev_owner, block_idx, lo, hi, imported) in
                grid.release_expired_hold_down(now_ns, &self.next_generation)
            {
                freed_total += 1;
                expired_to_prune.push((prev_owner, ai, block_idx));
                if !imported {
                    self.block_frees_total.fetch_add(1, Ordering::Relaxed);
                    pending_logs.push(NatLogEvent::new(
                        NatLogKind::BlockFree,
                        prev_owner.ip,
                        ext_ip,
                        prev_owner.routing_scope,
                        lo,
                        hi,
                        0,
                        now_ns,
                    ));
                }
            }
        }
        for (owner, ai, block_idx) in expired_to_prune {
            self.prune_subscriber_block(owner, ai, block_idx, Some(PBA_STATE_HOLD_DOWN));
        }

        // 2. Sweep idle active blocks past `active_block_timeout_ns`.
        let active_timeout = self.config.active_block_timeout_ns;
        for shard in self.shards.iter() {
            let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let mut empty_keys = Vec::new();
            for (&sub_key, sub) in subs.iter_mut() {
                let mut i = 0;
                while i < sub.blocks.len() {
                    let blk = &mut sub.blocks[i];
                    if blk.state == PBA_STATE_HOLD_DOWN && now_ns >= blk.hold_down_until_ns {
                        sub.blocks.swap_remove(i);
                        continue;
                    }
                    if active_timeout > 0
                        && blk.state == PBA_STATE_ACTIVE
                        && blk.active_ports == 0
                        && blk.is_idle_expired(now_ns, active_timeout)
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
                                    freed_total += 1;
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
                                sub.blocks.swap_remove(i);
                                continue;
                            } else {
                                blk.state = PBA_STATE_HOLD_DOWN;
                                blk.hold_down_until_ns = now_ns
                                    .saturating_add(self.config.block_hold_down_ns)
                                    .min(MAX_HOLD_DOWN_UNTIL_NS);
                            }
                        }
                    }
                    i += 1;
                }
                if sub.is_empty() {
                    empty_keys.push(sub_key);
                }
            }
            for k in empty_keys {
                subs.remove(&k);
            }
        }
        for ev in pending_logs {
            self.log_ring.emit(ev);
        }
        freed_total
    }

    /// Carry active/quarantined PBA block ownership and undrained RFC 8158
    /// attribution records across a config reload (`reseed_retained_from`,
    /// C7/R2-4, #20018). Always migrates pending `log_ring` records first.
    /// When `block_size` is unchanged, copies matching block ownership ONLY
    /// (with `active_ports = 0` and NO `overloaded_ports`) and emits explicit
    /// `BlockFree` records for blocks whose IP/range disappeared. When geometry
    /// changes (`block_size` differs or PBA is disabled), emits explicit
    /// `BlockFree` records for abandoned blocks and quarantines overlapping
    /// new-geometry slots for previously active/hold-down ranges so quarantined
    /// ports are never immediately reassigned.
    pub(crate) fn reseed_from(&self, prev: &PbaEngine, now_ns: u64) {
        self.log_ring.carry_from(&prev.log_ring);
        if !prev.config.enabled() {
            return;
        }
        let same_geometry =
            self.config.enabled() && self.config.block_size == prev.config.block_size;
        let mut carried_blocks: Vec<(PbaSubscriberKey, PbaBlock)> = Vec::new();
        let mut abandoned_blocks: Vec<(PbaSubscriberKey, PbaBlock)> = Vec::new();
        for shard in prev.shards.iter() {
            let subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            for (&sub_key, sub) in subs.iter() {
                for blk in &sub.blocks {
                    if same_geometry {
                        if let Some(new_ai) = self.index_of_ip(blk.external_ip) {
                            if let Some(new_bi) = self
                                .grids
                                .get(new_ai)
                                .and_then(|g| g.block_index_for_range(blk.port_low, blk.port_high))
                            {
                                let mut c = *blk;
                                c.addr_index = new_ai;
                                c.block_idx = new_bi;
                                c.active_ports = 0;
                                carried_blocks.push((sub_key, c));
                                continue;
                            }
                        }
                    }
                    abandoned_blocks.push((sub_key, *blk));
                }
            }
        }
        for (sub_key, blk) in carried_blocks {
            if let Some(grid) = self.grids.get(blk.addr_index) {
                let gen_val = blk.generation.max(1);
                if grid
                    .import_slot(
                        blk.block_idx,
                        sub_key,
                        gen_val,
                        blk.state,
                        blk.hold_down_until_ns,
                        blk.imported,
                    )
                    .is_ok()
                {
                    self.next_generation.fetch_max(gen_val, Ordering::Relaxed);
                    let shard = &self.shards[sub_key.shard_index()];
                    let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
                    let sub = subs.entry(sub_key).or_default();
                    let mut c = blk;
                    c.generation = gen_val;
                    if c.idle_deadline_ns.is_none() && c.last_active_ns == 0 {
                        c.last_active_ns = now_ns;
                    }
                    sub.blocks.push(c);
                }
            }
        }
        for (sub_key, blk) in abandoned_blocks {
            // #20018: only emit authoritative RFC 8158 BlockFree for locally
            // owned blocks (never for HA-imported standby copies).
            if !blk.imported {
                self.block_frees_total.fetch_add(1, Ordering::Relaxed);
                self.log_ring.ensure_allocated();
                self.log_ring.emit(NatLogEvent::new(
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
            if !self.config.enabled() {
                continue;
            }
            let quarantine_until = if blk.state == PBA_STATE_HOLD_DOWN
                && blk.hold_down_until_ns > now_ns
            {
                blk.hold_down_until_ns
            } else if blk.state == PBA_STATE_ACTIVE && self.config.block_hold_down_ns > 0 {
                now_ns.saturating_add(self.config.block_hold_down_ns)
            } else {
                0
            };
            if quarantine_until <= now_ns {
                continue;
            }
            let Some(new_ai) = self.index_of_ip(blk.external_ip) else {
                continue;
            };
            let Some(grid) = self.grids.get(new_ai) else {
                continue;
            };
            // #20018: install non-reclaimable geometry-change quarantine so NO
            // subscriber (including prior owners) can reclaim merged ports before
            // `max(T_i)` expires, without creating bogus shard blocks or duplicate
            // BlockFree events.
            grid.quarantine_overlapping_range(blk.port_low, blk.port_high, quarantine_until);
        }
    }

    /// #20018: carry undrained attribution logs and emit explicit `BlockFree`
    /// records for all locally owned old blocks when a pool edit replaces every
    /// IP address (`index_map.is_empty()`).
    pub(crate) fn carry_logs_and_abandon_from(&self, prev: &PbaEngine, now_ns: u64) {
        self.log_ring.carry_from(&prev.log_ring);
        if !prev.config.enabled() {
            return;
        }
        for shard in prev.shards.iter() {
            let subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            for (&sub_key, sub) in subs.iter() {
                for blk in &sub.blocks {
                    if !blk.imported {
                        self.block_frees_total.fetch_add(1, Ordering::Relaxed);
                        self.log_ring.ensure_allocated();
                        self.log_ring.emit(NatLogEvent::new(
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
                }
            }
        }
    }

    /// #20109: re-queue an undelivered RFC 8158 attribution event back to the
    /// front of this pool's ring.
    pub(crate) fn requeue_log_front(&self, ev: NatLogEvent) -> bool {
        self.log_ring.requeue_front(ev)
    }

    /// #20016: promote all HA-imported PBA blocks to locally authoritative on
    /// full RG activation so subsequent exports replicate inherited ACTIVE and
    /// HOLD_DOWN blocks back to a returning peer while keeping pre-activation
    /// standby non-echo intact.
    pub(crate) fn promote_imported_leases(&self) -> u64 {
        if !self.config.enabled() {
            return 0;
        }
        for grid in &self.grids {
            grid.promote_imported_slots();
        }
        let mut promoted = 0u64;
        for shard in self.shards.iter() {
            let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            for sub in subs.values_mut() {
                for blk in &mut sub.blocks {
                    if blk.imported {
                        blk.imported = false;
                        promoted += 1;
                    }
                }
            }
        }
        promoted
    }

    #[cfg(test)]
    pub(crate) fn debug_claim_slot_visits(&self) -> u64 {
        self.grids.iter().map(|g| g.claim_slot_visits()).sum()
    }

    #[cfg(test)]
    pub(crate) fn debug_min_hold_down_scan_visits(&self) -> u64 {
        self.grids
            .iter()
            .map(|g| g.min_hold_down_scan_visits())
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn debug_min_hold_down_recomputes(&self) -> u64 {
        self.grids
            .iter()
            .map(|g| g.min_hold_down_recomputes())
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn debug_full_until_ns(&self) -> Vec<u64> {
        self.grids.iter().map(|g| g.full_until_ns_raw()).collect()
    }

    #[cfg(test)]
    pub(crate) fn debug_reserved_log_slots(&self) -> usize {
        self.log_ring.reserved_event_slots()
    }

    /// Stream RFC 8158 `block-active` interim events directly from active blocks
    /// without overflowing the fixed-capacity `NatLogRing` (m1).
    pub(crate) fn snapshot_interim_events(&self, now_ns: u64) -> Vec<NatLogEvent> {
        if !self.config.enabled() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for shard in self.shards.iter() {
            let subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            for (&sub_key, sub) in subs.iter() {
                for blk in &sub.blocks {
                    if blk.state == PBA_STATE_ACTIVE {
                        out.push(NatLogEvent::new(
                            NatLogKind::BlockActive,
                            sub_key.ip,
                            blk.external_ip,
                            sub_key.routing_scope,
                            blk.port_low,
                            blk.port_high,
                            0,
                            now_ns,
                        ));
                    }
                }
            }
        }
        out
    }

    /// Build one synthetic RFC 8158 test event (`request security nat test-logging`)
    /// without enqueueing into `self.log_ring` so unrelated queued events are
    /// never displaced or miscounted as test output (#19845).
    pub(crate) fn build_test_event(&self, now_ns: u64) -> NatLogEvent {
        let ext_ip = self
            .pool_ips
            .first()
            .copied()
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
        let hi = if self.config.block_size > 0 {
            1024u16.saturating_add(self.config.block_size.saturating_sub(1))
        } else {
            1087
        };
        NatLogEvent::new(
            NatLogKind::BlockActive,
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            ext_ip,
            0,
            1024,
            hi,
            self.config.effective_max_blocks() as u32,
            now_ns,
        )
    }

    /// Emit one synthetic RFC 8158 test event into the ring (test helper).
    #[cfg(test)]
    pub(crate) fn emit_test_event(&self, now_ns: u64) -> NatLogEvent {
        let ev = self.build_test_event(now_ns);
        self.log_ring.ensure_allocated();
        self.log_ring.emit(ev);
        ev
    }

    /// Emit an arbitrary attribution event directly into the ring (test helper).
    #[cfg(test)]
    pub(crate) fn emit_log_event_for_test(&self, ev: NatLogEvent) {
        self.log_ring.ensure_allocated();
        self.log_ring.emit(ev);
    }

    pub(crate) fn drain_logs(&self, max: usize) -> Vec<NatLogEvent> {
        self.log_ring.drain(max)
    }

    /// Export all active and hold-down PBA block leases for HA replication.
    pub(crate) fn export_leases(&self, now_ns: u64) -> Vec<PbaBlockSyncRecord> {
        if !self.config.enabled() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for shard in self.shards.iter() {
            let subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            for (&sub_key, sub) in subs.iter() {
                for blk in &sub.blocks {
                    // R2-3: never echo HA-imported leases back to the peer.
                    if blk.imported {
                        continue;
                    }
                    let rem_active = if blk.state == PBA_STATE_ACTIVE
                        && self.config.active_block_timeout_ns > 0
                    {
                        blk.remaining_active_ns(now_ns, self.config.active_block_timeout_ns)
                    } else {
                        0
                    };
                    let rem_hd = if blk.state == PBA_STATE_HOLD_DOWN {
                        blk.hold_down_until_ns.saturating_sub(now_ns)
                    } else {
                        0
                    };
                    out.push(PbaBlockSyncRecord {
                        subscriber_ip: sub_key.ip,
                        routing_scope: sub_key.routing_scope,
                        external_ip: blk.external_ip,
                        port_low: blk.port_low,
                        port_high: blk.port_high,
                        generation: blk.generation,
                        remaining_active_ns: rem_active,
                        remaining_hold_down_ns: rem_hd,
                        state: blk.state,
                    });
                }
            }
        }
        out
    }

    /// Import replicated PBA block leases on standby node. Enforces strict
    /// generation ordering, prunes any displaced prior owner's shard (zero
    /// duplicate block ownership), preserves `remaining_active_ns`, and marks
    /// imported blocks so failover is hitless (C7).
    pub(crate) fn import_leases(&self, records: &[PbaBlockSyncRecord], now_ns: u64) -> u64 {
        if !self.config.enabled() {
            return 0;
        }
        let mut imported = 0u64;
        for rec in records {
            if rec.state != PBA_STATE_ACTIVE && rec.state != PBA_STATE_HOLD_DOWN {
                continue;
            }
            let Some(ai) = self.index_of_ip(rec.external_ip) else {
                continue;
            };
            let Some(grid) = self.grids.get(ai) else {
                continue;
            };
            let Some(block_idx) = grid.block_index_for_range(rec.port_low, rec.port_high) else {
                continue;
            };
            let sub_key = PbaSubscriberKey {
                ip: rec.subscriber_ip,
                routing_scope: rec.routing_scope,
            };
            let hd_until = if rec.state == PBA_STATE_HOLD_DOWN {
                now_ns.saturating_add(rec.remaining_hold_down_ns)
            } else {
                0
            };
            let Ok(displaced) = grid.import_slot(
                block_idx,
                sub_key,
                rec.generation,
                rec.state,
                hd_until,
                true,
            ) else {
                continue;
            };
            // R2-3: advance local generation floor so post-failover local
            // transitions always outrank imported generations.
            self.next_generation
                .fetch_max(rec.generation, Ordering::Relaxed);
            // Prune displaced prior owner FIRST (no nested shard locks).
            if let Some(prev_owner) = displaced {
                self.prune_subscriber_block(prev_owner, ai, block_idx, None);
            }
            // Preserve remaining active timeout on standby via an explicit
            // forward local deadline (#20699) so low receiver monotonic uptime
            // can never saturate away exported elapsed age.
            let (last_active_ns, idle_deadline_ns) = if rec.state == PBA_STATE_ACTIVE
                && self.config.active_block_timeout_ns > 0
            {
                let rem = rec
                    .remaining_active_ns
                    .min(self.config.active_block_timeout_ns);
                let elapsed = self.config.active_block_timeout_ns.saturating_sub(rem);
                (
                    now_ns.saturating_sub(elapsed),
                    Some(now_ns.saturating_add(rem)),
                )
            } else {
                (now_ns, None)
            };
            let shard = &self.shards[sub_key.shard_index()];
            let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let sub = subs.entry(sub_key).or_default();
            if let Some(existing) = sub
                .blocks
                .iter_mut()
                .find(|b| b.addr_index == ai && b.block_idx == block_idx)
            {
                existing.generation = rec.generation;
                existing.state = rec.state;
                existing.hold_down_until_ns = hd_until;
                existing.last_active_ns = last_active_ns;
                existing.idle_deadline_ns = idle_deadline_ns;
                existing.imported = true;
            } else {
                // R2-3: initialize `active_ports` from any synced flows that
                // arrived before this PBA block lease import.
                let pre_active_ports = sub
                    .overloaded_ports
                    .iter()
                    .filter(|&(&(p_ai, port), remotes)| {
                        p_ai == ai
                            && port >= rec.port_low
                            && port <= rec.port_high
                            && !remotes.is_empty()
                    })
                    .count() as u32;
                sub.blocks.push(PbaBlock {
                    addr_index: ai,
                    block_idx,
                    external_ip: rec.external_ip,
                    port_low: rec.port_low,
                    port_high: rec.port_high,
                    generation: rec.generation,
                    active_ports: pre_active_ports,
                    last_active_ns,
                    idle_deadline_ns,
                    hold_down_until_ns: hd_until,
                    state: rec.state,
                    imported: true,
                });
            }
            imported += 1;
        }
        imported
    }

    /// Clear all `imported == true` blocks on a standby node when the primary
    /// sends an authoritative empty full-set flush (last block freed on active).
    pub(crate) fn clear_imported_leases(&self) -> u64 {
        if !self.config.enabled() {
            return 0;
        }
        let mut cleared = 0u64;
        for shard in self.shards.iter() {
            let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let mut empty_keys = Vec::new();
            for (&sub_key, sub) in subs.iter_mut() {
                sub.blocks.retain(|blk| {
                    if blk.imported && blk.active_ports == 0 {
                        if let Some(grid) = self.grids.get(blk.addr_index) {
                            grid.clear_imported_slot(blk.block_idx, sub_key);
                        }
                        cleared += 1;
                        false
                    } else {
                        true
                    }
                });
                if sub.is_empty() {
                    empty_keys.push(sub_key);
                }
            }
            for k in empty_keys {
                subs.remove(&k);
            }
        }
        cleared
    }

    /// Reconcile a completed authoritative full-set PBA snapshot on the standby
    /// (#19744): remove any idle (`active_ports == 0`) `imported == true` block
    /// absent from `keep`, releasing both its grid slot and subscriber record
    /// while preserving surviving imports, locally owned blocks, and locally
    /// active reservations.
    pub(crate) fn prune_imported_leases_not_in(
        &self,
        keep: &rustc_hash::FxHashSet<(IpAddr, u16, u16, IpAddr, u32)>,
    ) -> u64 {
        if !self.config.enabled() {
            return 0;
        }
        let mut pruned = 0u64;
        for shard in self.shards.iter() {
            let mut subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            let mut empty_keys = Vec::new();
            for (&sub_key, sub) in subs.iter_mut() {
                sub.blocks.retain(|blk| {
                    let key = (
                        blk.external_ip,
                        blk.port_low,
                        blk.port_high,
                        sub_key.ip,
                        sub_key.routing_scope,
                    );
                    if blk.imported && blk.active_ports == 0 && !keep.contains(&key) {
                        if let Some(grid) = self.grids.get(blk.addr_index) {
                            grid.clear_imported_slot(blk.block_idx, sub_key);
                        }
                        pruned += 1;
                        false
                    } else {
                        true
                    }
                });
                if sub.is_empty() {
                    empty_keys.push(sub_key);
                }
            }
            for k in empty_keys {
                subs.remove(&k);
            }
        }
        pruned
    }

    /// Snapshot PBA / quota / hairpin / attribution log telemetry for `SourceNatPoolStatus`.
    pub(crate) fn snapshot(&self) -> PbaMetricsSnapshot {
        let mut active_blocks = 0u64;
        let mut quarantined_blocks = 0u64;
        let mut subscribers = 0u64;
        for grid in &self.grids {
            let g = grid.inner.lock().unwrap_or_else(|e| e.into_inner());
            active_blocks += g.owned_count as u64;
            quarantined_blocks += g.quarantined_count as u64;
        }
        for shard in self.shards.iter() {
            let subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            subscribers += subs.len() as u64;
        }
        PbaMetricsSnapshot {
            pba_enabled: self.config.enabled(),
            pba_block_size: self.config.block_size,
            pba_active_blocks: active_blocks,
            pba_quarantined_blocks: quarantined_blocks,
            pba_subscribers: subscribers,
            pba_block_allocs_total: self.block_allocs_total.load(Ordering::Relaxed),
            pba_block_frees_total: self.block_frees_total.load(Ordering::Relaxed),
            pba_grid_exhaustions_total: self.grid_exhaustions_total.load(Ordering::Relaxed),
            subscriber_quota_hits_total: self.subscriber_quota_hits_total.load(Ordering::Relaxed),
            hairpin_hits_total: self.hairpin_hits_total.load(Ordering::Relaxed),
            natlog_events_emitted_total: self.log_ring.emitted_total(),
            natlog_events_dropped_total: self.log_ring.dropped_total(),
        }
    }

    /// #19964: return `true` iff `(addr_index, port)` is already owned by
    /// `sub_key` under `port-overloading-factor > 1`, has room below the
    /// configured factor, and does not already carry `remote`.
    /// Must be called outside `PortAllocatorLiveState` / `LiveFlowShard` locks
    /// to preserve `#19244` lock ordering.
    pub(crate) fn can_accept_synced_overload(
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
        let subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sub) = subs.get(&sub_key) else {
            return false;
        };
        let Some(remotes) = sub.overloaded_ports.get(&(addr_index, port)) else {
            return false;
        };
        !remotes.is_empty() && remotes.len() < factor && !remotes.contains(&remote)
    }

    /// Audit internal PBA grid <-> subscriber shard consistency.
    pub(crate) fn audit_consistency(&self, pool_name: &str) -> Vec<NatAuditViolation> {
        let mut violations = Vec::new();
        if !self.config.enabled() {
            return violations;
        }
        let mut shard_active_total = 0usize;
        let mut shard_quarantined_total = 0usize;
        let mut seen_slots: FxHashSet<(usize, usize)> = FxHashSet::default();
        for shard in self.shards.iter() {
            let subs = shard.subscribers.lock().unwrap_or_else(|e| e.into_inner());
            for (&sub_key, sub) in subs.iter() {
                for blk in &sub.blocks {
                    if !seen_slots.insert((blk.addr_index, blk.block_idx)) {
                        violations.push(NatAuditViolation {
                            check: "pba-duplicate-block-owner".to_string(),
                            pool_name: pool_name.to_string(),
                            object: NatAuditObjectKey::PbaSlot {
                                addr_index: blk.addr_index,
                                block_idx: blk.block_idx,
                            },
                            detail: format!(
                                "block ({}, {}) owned by multiple subscribers (including {})",
                                blk.addr_index, blk.block_idx, sub_key.ip
                            ),
                        });
                    }
                    if blk.state == PBA_STATE_ACTIVE {
                        shard_active_total += 1;
                    } else if blk.state == PBA_STATE_HOLD_DOWN {
                        shard_quarantined_total += 1;
                    }
                    if let Some(grid) = self.grids.get(blk.addr_index) {
                        let g = grid.inner.lock().unwrap_or_else(|e| e.into_inner());
                        match g.slots.get(blk.block_idx).map(|s| s.state) {
                            Some(GridSlotState::Owned(o))
                                if o == sub_key && blk.state == PBA_STATE_ACTIVE => {}
                            Some(GridSlotState::HoldDown { prev_owner, .. })
                                if prev_owner == sub_key && blk.state == PBA_STATE_HOLD_DOWN => {}
                            other => {
                                violations.push(NatAuditViolation {
                                    check: "pba-grid-shard-mismatch".to_string(),
                                    pool_name: pool_name.to_string(),
                                    object: NatAuditObjectKey::PbaSubscriberBlock {
                                        addr_index: blk.addr_index,
                                        block_idx: blk.block_idx,
                                        subscriber_ip: sub_key.ip,
                                        routing_scope: sub_key.routing_scope,
                                    },
                                    detail: format!(
                                        "subscriber {} block [{}..{}] shard_state={} grid={:?}",
                                        sub_key.ip, blk.port_low, blk.port_high, blk.state, other
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
        let mut grid_owned = 0usize;
        let mut grid_hold_down = 0usize;
        for grid in &self.grids {
            let g = grid.inner.lock().unwrap_or_else(|e| e.into_inner());
            grid_owned += g.owned_count;
            // Non-reclaimable geometry-change `Quarantined` slots (#20018) do
            // not belong to any single subscriber shard; reconcile `HoldDown`
            // slots 1:1 with subscriber shard `PBA_STATE_HOLD_DOWN` blocks.
            grid_hold_down += g
                .slots
                .iter()
                .filter(|s| matches!(s.state, GridSlotState::HoldDown { .. }))
                .count();
        }
        if grid_owned != shard_active_total {
            violations.push(NatAuditViolation {
                check: "pba-active-count-drift".to_string(),
                pool_name: pool_name.to_string(),
                object: NatAuditObjectKey::PoolAggregate,
                detail: format!(
                    "grid owned_count={} != subscriber shard active={}",
                    grid_owned, shard_active_total
                ),
            });
        }
        if grid_hold_down != shard_quarantined_total {
            violations.push(NatAuditViolation {
                check: "pba-quarantined-count-drift".to_string(),
                pool_name: pool_name.to_string(),
                object: NatAuditObjectKey::PoolAggregate,
                detail: format!(
                    "grid hold_down_count={} != subscriber shard quarantined={}",
                    grid_hold_down, shard_quarantined_total
                ),
            });
        }
        violations
    }
}
