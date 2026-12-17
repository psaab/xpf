//! Bridge between `PortAllocator` and `PbaEngine`: PBA-backed flow allocation,
//! dynamic PAT port-overloading-factor fallback, O(1) automatic RFC 4787
//! hairpin reverse lookup, HA PBA block lease export/import, deferred
//! lock-safe PBA unlinking (#19244), attribution log draining, and live
//! allocator consistency auditing (#19581).

use super::pba::{
    NatAuditObjectKey, NatAuditViolation, NatLogEvent, PbaAllocOutcome, PbaBlockSyncRecord,
    PbaConfig, PbaMetricsSnapshot,
    PbaSubscriberKey, RemoteEndpoint,
};
use super::{
    LiveAllocation, NatHolder, PersistentSourceKey, PoolAddressFamily, PortAllocator,
    PortAllocatorLiveState, ReuseCount, ReverseIdentityBaseKey, SourceNatFlowKey, TranslatedTuple,
    UnlinkPortQuarantine,
};
use rustc_hash::FxHashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLockWriteGuard};

/// RAII write guard for `PortAllocatorLiveState` that drains any deferred PBA
/// / overloaded-PAT unlink operations AFTER dropping `self.shared.live.write()`,
/// preventing `#19244` AB-BA lock inversions by construction (#19581 C4).
pub(in crate::nat) struct LiveWriteGuard<'a> {
    pub(super) allocator: &'a PortAllocator,
    pub(super) guard: Option<RwLockWriteGuard<'a, PortAllocatorLiveState>>,
}

impl std::ops::Deref for LiveWriteGuard<'_> {
    type Target = PortAllocatorLiveState;

    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("LiveWriteGuard active")
    }
}

impl std::ops::DerefMut for LiveWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("LiveWriteGuard active")
    }
}

impl Drop for LiveWriteGuard<'_> {
    fn drop(&mut self) {
        let pending = self
            .guard
            .as_mut()
            .map(|g| std::mem::take(&mut g.pending_pba_unlinks))
            .unwrap_or_default();
        // Release `self.shared.live.write()` FIRST before touching PBA shards.
        drop(self.guard.take());
        if !pending.is_empty() {
            self.allocator.finish_deferred_pba_unlinks(pending);
        }
    }
}

/// Maximum retry attempts when external exclusion or 5-tuple collision rejects
/// a PBA / overloaded candidate port.
const MAX_PBA_CANDIDATE_RETRIES: usize = 64;

/// Per-allocator consistency audit summary returned to the coordinator.
#[derive(Clone, Debug, Default)]
pub(crate) struct AllocatorAuditSummary {
    pub(crate) live_flows: u64,
    pub(crate) allocated_ports: u64,
    pub(crate) active_pba_blocks: u64,
    pub(crate) quarantined_blocks: u64,
    pub(crate) pcp_pins: u64,
    pub(crate) violations: Vec<NatAuditViolation>,
}

/// Deferred PBA / overloaded-PAT release token returned by
/// `unlink_live_allocation_locked` so `PbaSubscriberShard` / `PbaAddrGrid`
/// locks are NEVER acquired while `PortAllocatorLiveState` or `LiveFlowShard`
/// is held (#19244 deadlock prevention).
#[derive(Clone, Copy, Debug)]
pub(super) enum DeferredPbaUnlink {
    FlowUnlink {
        flow: SourceNatFlowKey,
        translated_ip: IpAddr,
        addr_index: usize,
        port: u16,
        port_quarantine: UnlinkPortQuarantine,
    },
    /// #20013: release a PBA block port reference held by an adopted PCP PEER
    /// lease upon unpin/expiry/revocation.
    PcpHoldRelease {
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        now_ns: u64,
    },
}

impl PortAllocator {
    pub(crate) fn new_with_pba(
        num_addresses: usize,
        port_low: u16,
        port_high: u16,
        pba_config: PbaConfig,
    ) -> Self {
        let pool_ips: Arc<[IpAddr]> = (0..num_addresses)
            .map(|i| IpAddr::V4(Ipv4Addr::from(0xcb00_7100u32.wrapping_add(i as u32))))
            .collect();
        Self::new_with_pba_ips(pool_ips, port_low, port_high, pba_config)
    }

    /// #19581 C5 / #19733 / #19734: check whether an active PCP pin (PEER or MAP)
    /// matches `flow` and `pcp_scope` so outbound traffic reuses the PCP pin before
    /// dynamic PBA allocation without leaking across shared-pool sibling rules.
    pub(super) fn has_active_pcp_pin_for_flow(
        &self,
        flow: &SourceNatFlowKey,
        pcp_scope: Option<super::PcpOutboundScope<'_>>,
        now_ns: u64,
    ) -> bool {
        if !self.has_pcp_pins() {
            return false;
        }
        let peer_key = PersistentSourceKey {
            protocol: flow.protocol,
            src_ip: flow.src_ip,
            src_port: flow.src_port,
            routing_scope: flow.routing_scope,
            remote: Some((flow.dst_ip, flow.dst_port)),
        };
        let map_key = PersistentSourceKey {
            protocol: flow.protocol,
            src_ip: flow.src_ip,
            src_port: flow.src_port,
            routing_scope: flow.routing_scope,
            remote: None,
        };
        let live = self.read_live();
        [peer_key, map_key].iter().any(|key| {
            live.persistent_by_source.get(key).is_some_and(|lease| {
                lease.pcp_pinned
                    && !lease.revoked
                    && lease.expires_at_ns > now_ns
                    && live.pcp_metadata.get(key).is_some_and(|meta| {
                        meta.expires_at_ns > now_ns && meta.permits_outbound_scope(pcp_scope)
                    })
            })
        })
    }

    /// #19581 C4: defer PBA / overloaded-PAT unlink until `live` and
    /// `LiveFlowShard` locks are released (`LiveWriteGuard::drop`).
    /// Returns `true` if deferred to PBA/overload handling.
    pub(super) fn defer_pba_unlink_if_tracked_locked(
        &self,
        live: &mut PortAllocatorLiveState,
        flow: &SourceNatFlowKey,
        existing: &LiveAllocation,
        port_quarantine: UnlinkPortQuarantine,
    ) -> bool {
        if !self.has_pba_or_overload() {
            return false;
        }
        live.pending_pba_unlinks.push(DeferredPbaUnlink::FlowUnlink {
            flow: *flow,
            translated_ip: existing.translated.ip,
            addr_index: existing.addr_index,
            port: existing.translated.port,
            port_quarantine,
        });
        true
    }

    #[inline]
    pub(crate) fn pba_config(&self) -> PbaConfig {
        self.shared.pba.config()
    }

    #[inline]
    pub(crate) fn is_pba_enabled(&self) -> bool {
        self.shared.pba.is_enabled()
    }

    #[inline]
    pub(crate) fn record_hairpin_hit(&self) {
        self.shared.pba.record_hairpin_hit();
    }

    pub(crate) fn pba_snapshot(&self) -> PbaMetricsSnapshot {
        self.shared.pba.snapshot()
    }

    pub(crate) fn drain_nat_logs(&self, max: usize) -> Vec<NatLogEvent> {
        self.shared.pba.drain_logs(max)
    }

    pub(crate) fn requeue_nat_log_front(&self, ev: NatLogEvent) -> bool {
        self.shared.pba.requeue_log_front(ev)
    }

    pub(crate) fn promote_imported_pba_leases(&self) -> u64 {
        self.shared.pba.promote_imported_leases()
    }

    pub(crate) fn carry_pba_logs_and_abandon_from(&self, prev: &PortAllocator, now_ns: u64) {
        if self.same_allocator(prev) {
            return;
        }
        self.shared
            .pba
            .carry_logs_and_abandon_from(&prev.shared.pba, now_ns);
    }

    #[cfg(test)]
    pub(crate) fn debug_pba_claim_slot_visits(&self) -> u64 {
        self.shared.pba.debug_claim_slot_visits()
    }

    #[cfg(test)]
    pub(crate) fn debug_pba_min_hold_down_scan_visits(&self) -> u64 {
        self.shared.pba.debug_min_hold_down_scan_visits()
    }

    #[cfg(test)]
    pub(crate) fn debug_pba_min_hold_down_recomputes(&self) -> u64 {
        self.shared.pba.debug_min_hold_down_recomputes()
    }

    #[cfg(test)]
    pub(crate) fn debug_pba_full_until_ns(&self) -> Vec<u64> {
        self.shared.pba.debug_full_until_ns()
    }

    #[cfg(test)]
    pub(crate) fn debug_pba_reserved_log_slots(&self) -> usize {
        self.shared.pba.debug_reserved_log_slots()
    }

    pub(crate) fn snapshot_interim_nat_logs(&self, now_ns: u64) -> Vec<NatLogEvent> {
        self.shared.pba.snapshot_interim_events(now_ns)
    }

    pub(crate) fn sweep_pba_expired(&self, now_ns: u64) -> usize {
        self.shared.pba.sweep_expired(now_ns)
    }

    pub(crate) fn build_test_nat_log(&self, now_ns: u64) -> NatLogEvent {
        self.shared.pba.build_test_event(now_ns)
    }

    #[cfg(test)]
    pub(crate) fn emit_test_nat_log(&self, now_ns: u64) -> NatLogEvent {
        self.shared.pba.emit_test_event(now_ns)
    }

    #[cfg(test)]
    pub(crate) fn emit_nat_log_event_for_test(&self, ev: NatLogEvent) {
        self.shared.pba.emit_log_event_for_test(ev);
    }

    pub(crate) fn export_pba_leases(&self, now_ns: u64) -> Vec<PbaBlockSyncRecord> {
        self.shared.pba.export_leases(now_ns)
    }

    pub(crate) fn import_pba_leases(&self, records: &[PbaBlockSyncRecord], now_ns: u64) -> u64 {
        self.shared.pba.import_leases(records, now_ns)
    }

    pub(crate) fn clear_imported_pba_leases(&self) -> u64 {
        self.shared.pba.clear_imported_leases()
    }

    pub(crate) fn prune_imported_pba_leases_not_in(
        &self,
        keep: &rustc_hash::FxHashSet<(IpAddr, u16, u16, IpAddr, u32)>,
    ) -> u64 {
        self.shared.pba.prune_imported_leases_not_in(keep)
    }

    #[inline]
    pub(super) fn has_pba_or_overload(&self) -> bool {
        self.shared.pba.is_enabled() || self.shared.pba.config().effective_overload_factor() > 1
    }

    /// Update the O(1) sharded reverse hairpin index when a live allocation is
    /// published (leaf lock only; never calls back into `live` or `flows`).
    #[inline]
    pub(super) fn record_hairpin_live_entry(
        &self,
        flow: &SourceNatFlowKey,
        translated: TranslatedTuple,
    ) {
        self.shared.hairpin_index.insert(
            flow.protocol,
            translated.ip,
            translated.port,
            flow.routing_scope,
            flow.src_ip,
            flow.src_port,
        );
    }

    /// Remove a live allocation from the O(1) sharded reverse hairpin index.
    #[inline]
    pub(super) fn remove_hairpin_live_entry(
        &self,
        flow: &SourceNatFlowKey,
        translated: TranslatedTuple,
    ) {
        self.shared.hairpin_index.remove(
            flow.protocol,
            translated.ip,
            translated.port,
            flow.routing_scope,
            flow.src_ip,
            flow.src_port,
        );
    }

    /// #19964: check outside `live`/`flows` whether `flow` may share an already-
    /// occupied port bit under `port-overloading-factor > 1`.
    pub(super) fn can_accept_synced_overload(
        &self,
        flow: &SourceNatFlowKey,
        addr_index: usize,
        port: u16,
    ) -> bool {
        if self.shared.pba.config().effective_overload_factor() <= 1 {
            return false;
        }
        let sub_key = PbaSubscriberKey {
            ip: flow.src_ip,
            routing_scope: flow.routing_scope,
        };
        let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
        self.shared
            .pba
            .can_accept_synced_overload(sub_key, addr_index, port, remote)
    }

    /// #19964: atomically claim one synced-overload slot before locking `live`
    /// so concurrent synced imports cannot both pass `remotes.len() < factor`.
    pub(super) fn try_claim_synced_overload(
        &self,
        flow: &SourceNatFlowKey,
        addr_index: usize,
        port: u16,
    ) -> bool {
        if !self.has_pba_or_overload() {
            return false;
        }
        let sub_key = PbaSubscriberKey {
            ip: flow.src_ip,
            routing_scope: flow.routing_scope,
        };
        let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
        self.shared
            .pba
            .try_claim_synced_overload(sub_key, addr_index, port, remote)
    }

    /// #19964: roll back a pre-claimed synced-overload slot when the subsequent
    /// `live` reservation returned `Conflict` or `AlreadyReserved`. If rollback
    /// emptied `overloaded_ports` (last sibling concurrently closed) and no
    /// live PAT/persistent owner remains in `live`, frees the occupancy bit.
    pub(super) fn rollback_synced_overload(
        &self,
        flow: &SourceNatFlowKey,
        translated_ip: IpAddr,
        addr_index: usize,
        port: u16,
        now_ns: u64,
    ) {
        let sub_key = PbaSubscriberKey {
            ip: flow.src_ip,
            routing_scope: flow.routing_scope,
        };
        let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
        let emptied = self
            .shared
            .pba
            .rollback_synced_overload(sub_key, addr_index, port, remote, now_ns);
        if emptied && !self.live_owns_port_base(flow.protocol, translated_ip, port) {
            self.free_unstamped_translated_port_at(addr_index, port, now_ns);
        }
    }

    /// #19964: return `true` iff any live PAT flow or persistent lease in `live`
    /// still owns `(protocol, translated_ip, port)`. Called strictly outside PBA
    /// shard locks to guard occupancy-bit freeing against release-vs-sync races.
    fn live_owns_port_base(&self, protocol: u8, translated_ip: IpAddr, port: u16) -> bool {
        let rev = ReverseIdentityBaseKey {
            protocol,
            translated_ip,
            translated_port: port,
        };
        let live = self.read_live();
        live.reverse_identities.owns_base(&rev) || live.persistent_by_translated.contains_key(&rev)
    }

    /// #20013: convert an unshared dynamic flow into a PCP-held port reference
    /// before locking `live`. Rejects overloaded ports (`Err(())`).
    pub(super) fn try_convert_flow_to_pcp_hold(
        &self,
        flow: &SourceNatFlowKey,
        addr_index: usize,
        port: u16,
    ) -> Result<bool, ()> {
        if !self.has_pba_or_overload() {
            return Ok(false);
        }
        let sub_key = PbaSubscriberKey {
            ip: flow.src_ip,
            routing_scope: flow.routing_scope,
        };
        let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
        self.shared
            .pba
            .try_convert_flow_to_pcp_hold(sub_key, addr_index, port, remote)
    }

    /// #20013: undo `try_convert_flow_to_pcp_hold` if `live` validation fails.
    pub(super) fn rollback_pcp_hold(
        &self,
        flow: &SourceNatFlowKey,
        addr_index: usize,
        port: u16,
        held_pba_block: bool,
        restore_remote: bool,
    ) {
        if !self.has_pba_or_overload() {
            return;
        }
        let sub_key = PbaSubscriberKey {
            ip: flow.src_ip,
            routing_scope: flow.routing_scope,
        };
        let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
        self.shared.pba.rollback_pcp_hold(
            sub_key,
            addr_index,
            port,
            remote,
            held_pba_block,
            restore_remote,
        );
    }

    /// Reconcile an HA-synced `reserve_flow` reservation with PBA / overloaded
    /// subscriber accounting (must be called AFTER releasing `live`/`flows`).
    pub(super) fn reconcile_pba_synced_reserve(
        &self,
        flow: &SourceNatFlowKey,
        addr_index: usize,
        port: u16,
        now_ns: u64,
    ) {
        if !self.has_pba_or_overload() {
            return;
        }
        let sub_key = PbaSubscriberKey {
            ip: flow.src_ip,
            routing_scope: flow.routing_scope,
        };
        let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
        self.shared
            .pba
            .reconcile_synced_port_reserve(sub_key, addr_index, port, remote, now_ns);
    }

    /// Complete a deferred PBA / overloaded-PAT unlink AFTER `live` and
    /// `LiveFlowShard` locks have been released (#19244 lock-order invariant).
    pub(super) fn finish_deferred_pba_unlink(&self, deferred: Option<DeferredPbaUnlink>) {
        let Some(action) = deferred else {
            return;
        };
        match action {
            DeferredPbaUnlink::PcpHoldRelease {
                sub_key,
                addr_index,
                port,
                now_ns,
            } => {
                self.shared
                    .pba
                    .release_pba_pcp_hold(sub_key, addr_index, port, now_ns);
            }
            DeferredPbaUnlink::FlowUnlink {
                flow,
                translated_ip,
                addr_index,
                port,
                port_quarantine,
            } => {
                let sub_key = PbaSubscriberKey {
                    ip: flow.src_ip,
                    routing_scope: flow.routing_scope,
                };
                let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
                let (unlink_now_ns, skip_hold_down) = match port_quarantine {
                    UnlinkPortQuarantine::StampAt(ns) => (ns, false),
                    UnlinkPortQuarantine::UnstampedAt(ns) => (ns, false),
                    UnlinkPortQuarantine::GenerationTeardown => (0, true),
                };
                let should_free = if self.shared.pba.is_enabled() {
                    self.shared.pba.release_pba_port(
                        sub_key,
                        addr_index,
                        port,
                        remote,
                        unlink_now_ns,
                        skip_hold_down,
                    )
                } else {
                    self.shared
                        .pba
                        .release_dynamic_pat_port(sub_key, addr_index, port, remote)
                };
                if !should_free {
                    return;
                }
                // #19964: belt-and-suspenders guard against release-vs-sync port-bit
                // UAF — never clear the occupancy bit if another live PAT flow or
                // persistent lease still owns `(protocol, translated_ip, port)`.
                if self.live_owns_port_base(flow.protocol, translated_ip, port) {
                    return;
                }
                match port_quarantine {
                    UnlinkPortQuarantine::StampAt(now_ns) if now_ns != 0 => {
                        if let Some(tag) = Self::quarantine_stamp_tag_for_flow(&flow) {
                            self.free_translated_port_with_tag_at(addr_index, port, now_ns, tag);
                        } else {
                            self.free_unstamped_translated_port_at(addr_index, port, now_ns);
                        }
                    }
                    UnlinkPortQuarantine::StampAt(_) | UnlinkPortQuarantine::GenerationTeardown => {
                        self.free_unstamped_translated_port_at(addr_index, port, 0);
                    }
                    UnlinkPortQuarantine::UnstampedAt(now_ns) => {
                        self.free_unstamped_translated_port_at(addr_index, port, now_ns);
                    }
                }
            }
        }
    }

    pub(super) fn finish_deferred_pba_unlinks(&self, items: Vec<DeferredPbaUnlink>) {
        for d in items {
            self.finish_deferred_pba_unlink(Some(d));
        }
    }

    /// Allocate a translation for `flow` via dynamic PBA (when enabled on this
    /// pool), preserving exact `LiveFlowMap` + `pat_owners` + `hairpin_index` +
    /// holder accounting with ZERO per-flow `Vec` allocations and ZERO lock-order
    /// inversions (#19244).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn allocate_pba_translation(
        &self,
        flow: SourceNatFlowKey,
        family_addresses: PoolAddressFamily<'_>,
        family_offset: usize,
        address_persistent: bool,
        now_ns: u64,
        holder: NatHolder,
        excluded: Option<&dyn Fn(usize, u16) -> bool>,
        pcp_scope: Option<super::PcpOutboundScope<'_>>,
    ) -> Result<TranslatedTuple, super::super::source::SourceNatFailureReason> {
        // 1. Check idempotent flow reuse on the flow shard WITHOUT locking `live`.
        {
            let mut shard = self.lock_flow_shard_counted(&flow);
            if let Some(slot) = shard.map.get_mut(&flow) {
                let existing = self.reenter_existing_locked(slot, holder, ReuseCount::Counted);
                return Ok(existing);
            }
        }

        let family_len = family_addresses.len();
        if family_len == 0 {
            return Err(super::super::source::SourceNatFailureReason::WrongAddressFamily);
        }
        let sub_key = PbaSubscriberKey {
            ip: flow.src_ip,
            routing_scope: flow.routing_scope,
        };
        let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
        let preferred_port = (flow.src_port >= self.port_low && flow.src_port <= self.port_high)
            .then_some(flow.src_port);
        let mut rejected: FxHashSet<(usize, u16)> = FxHashSet::default();

        for attempt in 0..MAX_PBA_CANDIDATE_RETRIES {
            let seed = super::occupancy::pat_mix(
                sub_key.shard_hash()
                    ^ u64::from(flow.src_port)
                    ^ (u64::from(flow.dst_port) << 16)
                    ^ (attempt as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
            );
            let outcome = self.shared.pba.allocate_pba_port(
                sub_key,
                family_offset,
                family_len,
                &self.shared.occupancy,
                address_persistent,
                if attempt == 0 { preferred_port } else { None },
                remote,
                seed,
                now_ns,
                &rejected,
            );
            let (abs_index, port) = match outcome {
                PbaAllocOutcome::Allocated {
                    addr_index, port, ..
                } => (addr_index, port),
                PbaAllocOutcome::QuotaExceeded | PbaAllocOutcome::GridExhausted => {
                    self.shared.exhaustion_total.fetch_add(1, Ordering::Relaxed);
                    return Err(super::super::source::SourceNatFailureReason::AllocatorExhausted);
                }
            };

            // C4: Evaluate `excluded` strictly OUTSIDE the PBA shard lock (#19244).
            if excluded.is_some_and(|ex| ex(abs_index, port)) {
                self.shared
                    .probe_excluded_hit
                    .store(true, Ordering::Relaxed);
                rejected.insert((abs_index, port));
                self.rollback_pba_unpublished(sub_key, abs_index, port, remote, now_ns);
                continue;
            }

            let Some(&ext_ip) = self.shared.pba.pool_ips().get(abs_index) else {
                self.rollback_pba_unpublished(sub_key, abs_index, port, remote, now_ns);
                self.shared.exhaustion_total.fetch_add(1, Ordering::Relaxed);
                return Err(super::super::source::SourceNatFailureReason::AllocatorExhausted);
            };
            let translated = TranslatedTuple { ip: ext_ip, port };

            // 2. Publish atomically into `live` + `flows` + `pat_owners` (single `live` lock).
            let mut collision_retry = false;
            let mut exhausted = false;
            let mut existing_reuse = None;
            {
                let mut live = self.lock_live();
                let mut shard = self.lock_flow_shard_counted(&flow);
                if let Some(slot) = shard.map.get_mut(&flow) {
                    existing_reuse =
                        Some(self.reenter_existing_locked(slot, holder, ReuseCount::Counted));
                } else if live.pat_owns_wire_identity(&flow, translated)
                    || live.address_only_owns_wire_identity(&flow, translated)
                {
                    // C2 / R2-5: Defense-in-depth against same-5-tuple PAT or
                    // address-only wire identity collision.
                    collision_retry = true;
                } else {
                    let new_alloc = LiveAllocation {
                        translated,
                        addr_index: abs_index,
                        address_only: false,
                        deterministic: false,
                        persistent_key: None,
                        promotion_timeout_ns: None,
                        holders: holder.bit(),
                        shared_held: holder.is_shared_authority(),
                        origin_pcp_scope: super::pcp::PcpOriginTags::from_outbound(pcp_scope),
                    };
                    if !live.carry_targets.is_empty() {
                        if !self.shared.flows.admit_one(self.shared.max_tracked_flows) {
                            exhausted = true;
                        } else {
                            drop(shard);
                            if self
                                .try_propagate_carry_mint_locked(
                                    &mut live, flow, new_alloc, holder, None, now_ns,
                                )
                                .is_err()
                            {
                                self.shared.flows.unadmit_one();
                                collision_retry = true;
                            } else {
                                let mut shard = self.shared.flows.get_mut_shard(&flow);
                                self.shared
                                    .flows
                                    .insert_admitted_in_shard(&mut shard, flow, new_alloc);
                                live.record_pat_owner(&flow, translated);
                            }
                        }
                    } else if !self.shared.flows.try_insert_in_shard(
                        &mut shard,
                        flow,
                        new_alloc,
                        self.shared.max_tracked_flows,
                    ) {
                        exhausted = true;
                    } else {
                        live.record_pat_owner(&flow, translated);
                    }
                }
            }
            // `live` and `shard` are now dropped before any PBA rollback!
            if let Some(existing) = existing_reuse {
                self.rollback_pba_unpublished(sub_key, abs_index, port, remote, now_ns);
                return Ok(existing);
            }
            if collision_retry {
                rejected.insert((abs_index, port));
                self.rollback_pba_unpublished(sub_key, abs_index, port, remote, now_ns);
                continue;
            }
            if exhausted {
                self.rollback_pba_unpublished(sub_key, abs_index, port, remote, now_ns);
                self.shared.exhaustion_total.fetch_add(1, Ordering::Relaxed);
                return Err(super::super::source::SourceNatFailureReason::AllocatorExhausted);
            }
            self.record_hairpin_live_entry(&flow, translated);
            self.shared
                .allocations_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok(translated);
        }

        self.shared.exhaustion_total.fetch_add(1, Ordering::Relaxed);
        Err(super::super::source::SourceNatFailureReason::AllocatorExhausted)
    }

    /// Fallback for non-PBA dynamic PAT with `port-overloading-factor > 1`:
    /// called ONLY after fresh port allocation is exhausted (C2).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_allocate_overloaded_pat(
        &self,
        flow: SourceNatFlowKey,
        family_addresses: PoolAddressFamily<'_>,
        family_offset: usize,
        now_ns: u64,
        holder: NatHolder,
        excluded: Option<&dyn Fn(usize, u16) -> bool>,
        pcp_scope: Option<super::PcpOutboundScope<'_>>,
    ) -> Option<TranslatedTuple> {
        if self.shared.pba.is_enabled() || self.shared.pba.config().effective_overload_factor() <= 1
        {
            return None;
        }
        let family_len = family_addresses.len();
        if family_len == 0 {
            return None;
        }
        let sub_key = PbaSubscriberKey {
            ip: flow.src_ip,
            routing_scope: flow.routing_scope,
        };
        let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
        let mut rejected: FxHashSet<(usize, u16)> = FxHashSet::default();

        for _ in 0..MAX_PBA_CANDIDATE_RETRIES {
            let (abs_index, port) = self.shared.pba.try_allocate_overloaded_pat(
                sub_key,
                family_offset,
                family_len,
                remote,
                &rejected,
            )?;
            // C4: Check exclusion outside PBA shard lock.
            if excluded.is_some_and(|ex| ex(abs_index, port)) {
                self.shared
                    .probe_excluded_hit
                    .store(true, Ordering::Relaxed);
                rejected.insert((abs_index, port));
                self.rollback_overloaded_pat_unpublished(sub_key, abs_index, port, remote);
                continue;
            }
            let Some(&ext_ip) = self.shared.pba.pool_ips().get(abs_index) else {
                self.rollback_overloaded_pat_unpublished(sub_key, abs_index, port, remote);
                return None;
            };
            let translated = TranslatedTuple { ip: ext_ip, port };
            let mut collision_retry = false;
            let mut failed = false;
            let mut existing_reuse = None;
            {
                let mut live = self.lock_live();
                let mut shard = self.lock_flow_shard_counted(&flow);
                if let Some(slot) = shard.map.get_mut(&flow) {
                    existing_reuse =
                        Some(self.reenter_existing_locked(slot, holder, ReuseCount::Counted));
                } else if live.pat_owns_wire_identity(&flow, translated)
                    || live.address_only_owns_wire_identity(&flow, translated)
                {
                    collision_retry = true;
                } else {
                    let new_alloc = LiveAllocation {
                        translated,
                        addr_index: abs_index,
                        address_only: false,
                        deterministic: false,
                        persistent_key: None,
                        promotion_timeout_ns: None,
                        holders: holder.bit(),
                        shared_held: holder.is_shared_authority(),
                        origin_pcp_scope: super::pcp::PcpOriginTags::from_outbound(pcp_scope),
                    };
                    if !live.carry_targets.is_empty() {
                        if !self.shared.flows.admit_one(self.shared.max_tracked_flows) {
                            failed = true;
                        } else {
                            drop(shard);
                            if self
                                .try_propagate_carry_mint_locked(
                                    &mut live, flow, new_alloc, holder, None, now_ns,
                                )
                                .is_err()
                            {
                                self.shared.flows.unadmit_one();
                                collision_retry = true;
                            } else {
                                let mut shard = self.shared.flows.get_mut_shard(&flow);
                                self.shared
                                    .flows
                                    .insert_admitted_in_shard(&mut shard, flow, new_alloc);
                                live.record_pat_owner(&flow, translated);
                            }
                        }
                    } else if !self.shared.flows.try_insert_in_shard(
                        &mut shard,
                        flow,
                        new_alloc,
                        self.shared.max_tracked_flows,
                    ) {
                        failed = true;
                    } else {
                        live.record_pat_owner(&flow, translated);
                    }
                }
            }
            if let Some(existing) = existing_reuse {
                self.rollback_overloaded_pat_unpublished(sub_key, abs_index, port, remote);
                return Some(existing);
            }
            if collision_retry {
                rejected.insert((abs_index, port));
                self.rollback_overloaded_pat_unpublished(sub_key, abs_index, port, remote);
                continue;
            }
            if failed {
                self.rollback_overloaded_pat_unpublished(sub_key, abs_index, port, remote);
                return None;
            }
            self.record_hairpin_live_entry(&flow, translated);
            self.shared
                .allocations_total
                .fetch_add(1, Ordering::Relaxed);
            return Some(translated);
        }
        None
    }

    /// Record a freshly allocated non-PBA PAT port for `port-overloading-factor > 1`.
    pub(super) fn record_dynamic_pat_if_tracked(
        &self,
        flow: &SourceNatFlowKey,
        addr_index: usize,
        port: u16,
    ) {
        if self.shared.pba.is_enabled() || self.shared.pba.config().effective_overload_factor() <= 1
        {
            return;
        }
        let sub_key = PbaSubscriberKey {
            ip: flow.src_ip,
            routing_scope: flow.routing_scope,
        };
        let remote: RemoteEndpoint = (flow.protocol, flow.dst_ip, flow.dst_port);
        self.shared
            .pba
            .record_dynamic_pat_alloc(sub_key, addr_index, port, remote);
    }

    fn rollback_pba_unpublished(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
        now_ns: u64,
    ) {
        // C2 / M3: ALWAYS free the occupancy bit whenever `release_pba_port`
        // reports that no remaining overloaded flows hold this port!
        if self
            .shared
            .pba
            .release_pba_port(sub_key, addr_index, port, remote, now_ns, false)
        {
            if let Some(occ) = self.shared.occupancy.get(addr_index) {
                occ.free_no_recycle(port);
            }
        }
    }

    fn rollback_overloaded_pat_unpublished(
        &self,
        sub_key: PbaSubscriberKey,
        addr_index: usize,
        port: u16,
        remote: RemoteEndpoint,
    ) {
        // C2 / M3: ALWAYS free the occupancy bit whenever the last flow drops.
        if self
            .shared
            .pba
            .release_dynamic_pat_port(sub_key, addr_index, port, remote)
        {
            if let Some(occ) = self.shared.occupancy.get(addr_index) {
                occ.free_no_recycle(port);
            }
        }
    }

    /// O(1) RFC 4787 automatic hairpin reverse lookup (C1):
    /// 1. Checks the 64-shard `HairpinReverseIndex` for live SNAT / PBA / PAT
    ///    mappings scoped strictly to `routing_scope`.
    /// 2. Falls back to O(1) `live.persistent_by_translated` for idle/active
    ///    PCP or persistent-NAT leases, enforcing `lease.revoked`,
    ///    `pcp_metadata.expires_at_ns`, `pcp_metadata.filters`,
    ///    `persistent_permissions`, and `routing_scope`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lookup_hairpin_target(
        &self,
        protocol: u8,
        dst_ip: IpAddr,
        dst_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
        routing_scope: u32,
        now_ns: u64,
    ) -> Option<(IpAddr, u16)> {
        // 1. O(1) live dynamic PAT / PBA / active-session reverse lookup.
        if let Some(target) =
            self.shared
                .hairpin_index
                .lookup(protocol, dst_ip, dst_port, routing_scope)
        {
            return Some(target);
        }

        // 2. O(1) persistent / PCP lease reverse lookup with full lease/filter enforcement.
        let reverse = ReverseIdentityBaseKey {
            protocol,
            translated_ip: dst_ip,
            translated_port: dst_port,
        };
        let live = self.read_live();
        let keys = live.persistent_by_translated.get(&reverse)?;
        let mut matched: Option<(IpAddr, u16)> = None;
        for key in keys {
            if key.routing_scope != routing_scope {
                continue;
            }
            let Some(lease) = live.persistent_by_source.get(key) else {
                continue;
            };
            if lease.revoked
                || (lease.active_flows == 0
                    && lease.inbound_flows == 0
                    && lease.expires_at_ns <= now_ns)
            {
                continue;
            }
            if lease.pcp_pinned {
                let Some(meta) = live.pcp_metadata.get(key) else {
                    continue;
                };
                if let Some((want_ip, want_port)) = key.remote {
                    if want_ip != remote_ip || want_port != remote_port {
                        continue;
                    }
                }
                if meta.expires_at_ns <= now_ns || !meta.permits_inbound(remote_ip, remote_port) {
                    continue;
                }
            } else {
                // #20066: fail closed when a non-PCP persistent lease has no
                // recorded permission bucket (matching persistent inbound lookup),
                // and enforce endpoint-filtering permissions on present scopes.
                let Some(perms) = live.persistent_permissions.get(key) else {
                    continue;
                };
                let allowed = perms.scopes.values().any(|s| {
                    s.any_remote
                        || s.remotes.contains(&(remote_ip, 0))
                        || s.remotes.contains(&(remote_ip, remote_port))
                });
                if perms.scopes.is_empty() || !allowed {
                    continue;
                }
            }
            let cand = (key.src_ip, key.src_port);
            if matched.is_some_and(|prev| prev != cand) {
                return None;
            }
            matched = Some(cand);
        }
        matched
    }

    /// Audit live allocator + PBA invariants (`show security nat consistency`).
    pub(crate) fn audit_consistency(&self, pool_name: &str) -> AllocatorAuditSummary {
        let (live_flows, bitmap_backed_flows) = self.shared.flows.counts();
        let live_flows = live_flows as u64;
        let bitmap_backed_flows = bitmap_backed_flows as u64;
        let mut allocated_ports = 0u64;
        for occ in &self.shared.occupancy {
            allocated_ports += occ.occupied_count() as u64;
        }
        let pcp_pins = self.shared.pcp_pinned_count.load(Ordering::Relaxed);
        let pba_snap = self.shared.pba.snapshot();
        let mut violations = self.shared.pba.audit_consistency(pool_name);
        let has_overload = self.shared.pba.config().effective_overload_factor() > 1;
        // #19843: compare only bitmap-backed PAT flow obligations against
        // occupied bitmap ports; address-only (port no-translation) flows
        // hold reverse-identity tokens without claiming a port bitmap bit.
        if !has_overload
            && !self.shared.pba.is_enabled()
            && pcp_pins == 0
            && bitmap_backed_flows > allocated_ports
        {
            violations.push(NatAuditViolation {
                check: "allocator-live-exceeds-occupied".to_string(),
                pool_name: pool_name.to_string(),
                object: NatAuditObjectKey::PoolAggregate,
                detail: format!(
                    "bitmap_backed_flows={} (live_flows={}) > occupied_ports={}",
                    bitmap_backed_flows, live_flows, allocated_ports
                ),
            });
        }
        AllocatorAuditSummary {
            live_flows,
            allocated_ports,
            active_pba_blocks: pba_snap.pba_active_blocks,
            quarantined_blocks: pba_snap.pba_quarantined_blocks,
            pcp_pins,
            violations,
        }
    }
}
