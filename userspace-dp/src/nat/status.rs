// Source NAT pool status aggregation.
//
// Reads a flat status snapshot from each pool's `PortAllocator` (both
// `security nat source` rules and `security nat nat64` rule-sets, #19465) and
// packs it into the wire `SourceNatPoolStatus` consumed by the control plane.

use super::allocator::PortAllocatorSnapshot;
use super::source::SourceNatRule;
use crate::nat64::{Nat64Prefix, Nat64State};
use crate::SourceNatPoolStatus;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn source_nat_pool_statuses(rules: &[SourceNatRule]) -> Vec<SourceNatPoolStatus> {
    let mut cache: FxHashMap<u64, PortAllocatorSnapshot> = FxHashMap::default();
    rules
        .iter()
        .filter(|rule| rule.pool_mode)
        .map(|rule| {
            // #20909: cache one snapshot per allocator identity within a single
            // projection so rules sharing a pool never repeat occupancy bitmap
            // popcounts or PBA grid/subscriber-shard locks, and always report
            // consistent gauges within one reply.
            let alloc_id = rule.pool_allocator.allocator_id();
            let snap = *cache
                .entry(alloc_id)
                .or_insert_with(|| rule.pool_allocator.snapshot());
            SourceNatPoolStatus {
                rule_name: rule.name.clone(),
                pool_name: rule.pool_name.clone(),
                address_count: rule.pool_addresses_v4.len() + rule.pool_addresses_v6.len(),
                // #6812: the configured range rides on the rule (config), not
                // the allocator (state) — a FAILED pool builds no allocator,
                // and `pool_allocator` is the empty default (1024-65535)
                // there. Reading the rule keeps the displayed range truthful
                // for exactly the pools an operator is debugging.
                port_low: rule.pool_port_low,
                port_high: rule.pool_port_high,
                persistent_nat: rule.persistent_nat,
                // #2823: the legacy binary permit-any-remote-host flag is
                // kept for wire skew with an older control plane.
                persistent_nat_permit_any_remote_host: rule.persistent_nat_permit
                    == crate::nat::source::PersistentNatPermit::AnyRemoteHost,
                // #3193: carry the full three-way permit mode so the SHOW
                // path can distinguish target-host from target-host-port.
                persistent_nat_permit: rule.persistent_nat_permit.as_wire().to_string(),
                persistent_nat_inactivity_timeout: rule.persistent_nat_inactivity_timeout_secs,
                live_flows: snap.live_flows,
                used_ports: snap.used_ports,
                persistent_leases: snap.persistent_leases,
                max_tracked_flows: snap.max_tracked_flows,
                allocations_total: snap.allocations_total,
                reuses_total: snap.reuses_total,
                exhaustion_total: snap.exhaustion_total,
                idle_lease_import_capacity_total: snap.idle_lease_import_capacity_total,
                allocator_id: snap.allocator_id,
                persistent_admitted_total: snap.persistent_admitted_total,
                persistent_declined_total: snap.persistent_declined_total,
                // #4800/#17036: counted lock contention split by domain
                // (flow-shard vs live-write) for the new-flow ceiling
                // harness; legacy live_lock_* are the documented sums.
                flow_shard_lock_acquisitions_total: snap.flow_shard_lock_acquisitions_total,
                flow_shard_lock_contended_total: snap.flow_shard_lock_contended_total,
                live_write_lock_acquisitions_total: snap.live_write_lock_acquisitions_total,
                live_write_lock_contended_total: snap.live_write_lock_contended_total,
                live_lock_acquisitions_total: snap.live_lock_acquisitions_total,
                live_lock_contended_total: snap.live_lock_contended_total,
                // #9392: the recycled-phase walk cost, so an operator can see
                // whether the #9327 non-amortizing cliff is REACHED on a real
                // pool. Published as a complete pair — the pop count alone
                // answers nothing.
                recycle_scan_pops_total: snap.recycle_scan_pops_total,
                recycle_scan_walks_total: snap.recycle_scan_walks_total,
                pba_enabled: snap.pba.pba_enabled,
                pba_block_size: snap.pba.pba_block_size,
                pba_active_blocks: snap.pba.pba_active_blocks,
                pba_quarantined_blocks: snap.pba.pba_quarantined_blocks,
                pba_subscribers: snap.pba.pba_subscribers,
                pba_block_allocs_total: snap.pba.pba_block_allocs_total,
                pba_block_frees_total: snap.pba.pba_block_frees_total,
                pba_grid_exhaustions_total: snap.pba.pba_grid_exhaustions_total,
                subscriber_quota_hits_total: snap.pba.subscriber_quota_hits_total,
                hairpin_hits_total: snap.pba.hairpin_hits_total,
                natlog_events_emitted_total: snap.pba.natlog_events_emitted_total,
                natlog_events_dropped_total: snap.pba.natlog_events_dropped_total,
            }
        })
        .collect()
}

/// #19465: export pool statuses for BOTH `security nat source` rules AND
/// `security nat nat64` rule-sets. Every valid NAT64 source pool is
/// NAT64-only (#5144 forbids sharing external IPv4 pools between SNAT and
/// NAT64), so iterating only `source_nat_rules` left every NAT64 pool's
/// `PortAllocator` invisible to `AppliedNATView`, `natpoolalarm`, and pool
/// occupancy surfaces. Runs only on the slow control/status poll path.
pub(crate) fn source_nat_pool_statuses_with_nat64(
    rules: &[SourceNatRule],
    nat64: &Nat64State,
) -> Vec<SourceNatPoolStatus> {
    let mut out = source_nat_pool_statuses(rules);
    if nat64.prefixes.is_empty() {
        return out;
    }
    let mut cache: FxHashMap<u64, PortAllocatorSnapshot> = FxHashMap::default();

    // Pools already represented by a constructed source-NAT rule stay owned by
    // that row (strict #5144 makes the sets disjoint; on lenient overlap
    // configs this prevents emitting a duplicate pool row).
    let snat_constructed: BTreeSet<String> = out
        .iter()
        .filter(|row| !row.pool_name.is_empty() && row.max_tracked_flows > 0)
        .map(|row| row.pool_name.clone())
        .collect();

    // Group NAT64 prefixes by `pool_name` in deterministic lexicographic order.
    let mut by_pool: BTreeMap<&str, Vec<&Nat64Prefix>> = BTreeMap::new();
    for prefix in &nat64.prefixes {
        if prefix.pool_name.is_empty() || snat_constructed.contains(prefix.pool_name.as_str()) {
            continue;
        }
        by_pool
            .entry(prefix.pool_name.as_str())
            .or_default()
            .push(prefix);
    }

    for (pool_name, prefixes) in by_pool {
        let snaps: Vec<(&Nat64Prefix, PortAllocatorSnapshot)> = prefixes
            .into_iter()
            .map(|p| {
                let id = p.port_allocator.allocator_id();
                let snap = *cache
                    .entry(id)
                    .or_insert_with(|| p.port_allocator.snapshot());
                (p, snap)
            })
            .collect();
        // #19465: emit ONLY constructed allocators (`max_tracked_flows > 0`).
        // Unconstructed NAT64 prefixes (quarantined via `pool_unusable` or
        // refused by `NAT64_AGGREGATE_BUDGET`) install an empty pool and must
        // be omitted rather than fabricating a healthy-looking 0-used row or
        // masquerading as a legacy helper with `max_tracked_flows == 0`.
        let mut selected: Vec<&(&Nat64Prefix, _)> = snaps
            .iter()
            .filter(|(_, s)| s.max_tracked_flows > 0)
            .collect();
        if selected.is_empty() {
            continue;
        }
        // Sort deterministically by `(rule_name, prefix_bytes)` so `rule_name`,
        // `port_low`, `port_high`, and flow-pressure tie-breaks are invariant
        // to config ordering.
        selected.sort_by(|(pa, _), (pb, _)| {
            pa.name
                .as_str()
                .cmp(pb.name.as_str())
                .then_with(|| pa.prefix_bytes.cmp(&pb.prefix_bytes))
        });
        let (first_prefix, first_snap) = *selected[0];

        let address_count = if selected.len() == 1 {
            first_prefix.pool_v4.len()
        } else {
            // Multiple prefixes sharing one pool share the same external IPv4
            // address space — count unique addresses so capacity is never
            // double-counted.
            selected
                .iter()
                .flat_map(|(p, _)| p.pool_v4.iter().copied())
                .collect::<BTreeSet<_>>()
                .len()
        };

        // Instantaneous occupancy gauges aggregate by PEAK pressure across
        // participating prefixes so utilization stays bounded in [0, 100%]
        // (preserving 90%+0%=90% without dilution and avoiding false alarms on
        // 45%+45%). Lifetime monotonic counters sum via `saturating_add`.
        let mut used_ports = first_snap.used_ports;
        let mut live_flows = first_snap.live_flows;
        let mut persistent_leases = first_snap.persistent_leases;
        let mut max_tracked_flows = first_snap.max_tracked_flows;
        let mut best_tracked = live_flows.max(persistent_leases);

        let mut allocations_total = 0u64;
        let mut reuses_total = 0u64;
        let mut exhaustion_total = 0u64;
        let mut idle_lease_import_capacity_total = 0u64;
        let mut persistent_admitted_total = 0u64;
        let mut persistent_declined_total = 0u64;
        let mut flow_shard_lock_acquisitions_total = 0u64;
        let mut flow_shard_lock_contended_total = 0u64;
        let mut live_write_lock_acquisitions_total = 0u64;
        let mut live_write_lock_contended_total = 0u64;
        let mut live_lock_acquisitions_total = 0u64;
        let mut live_lock_contended_total = 0u64;
        let mut recycle_scan_pops_total = 0u64;
        let mut recycle_scan_walks_total = 0u64;
        let mut allocator_ids = Vec::with_capacity(selected.len());

        for (_, snap) in &selected {
            used_ports = used_ports.max(snap.used_ports);
            let cand_tracked = snap.live_flows.max(snap.persistent_leases);
            if u128::from(cand_tracked) * u128::from(max_tracked_flows)
                > u128::from(best_tracked) * u128::from(snap.max_tracked_flows)
            {
                live_flows = snap.live_flows;
                persistent_leases = snap.persistent_leases;
                max_tracked_flows = snap.max_tracked_flows;
                best_tracked = cand_tracked;
            }
            allocations_total = allocations_total.saturating_add(snap.allocations_total);
            reuses_total = reuses_total.saturating_add(snap.reuses_total);
            exhaustion_total = exhaustion_total.saturating_add(snap.exhaustion_total);
            idle_lease_import_capacity_total =
                idle_lease_import_capacity_total.saturating_add(snap.idle_lease_import_capacity_total);
            persistent_admitted_total =
                persistent_admitted_total.saturating_add(snap.persistent_admitted_total);
            persistent_declined_total =
                persistent_declined_total.saturating_add(snap.persistent_declined_total);
            flow_shard_lock_acquisitions_total = flow_shard_lock_acquisitions_total
                .saturating_add(snap.flow_shard_lock_acquisitions_total);
            flow_shard_lock_contended_total = flow_shard_lock_contended_total
                .saturating_add(snap.flow_shard_lock_contended_total);
            live_write_lock_acquisitions_total = live_write_lock_acquisitions_total
                .saturating_add(snap.live_write_lock_acquisitions_total);
            live_write_lock_contended_total = live_write_lock_contended_total
                .saturating_add(snap.live_write_lock_contended_total);
            live_lock_acquisitions_total =
                live_lock_acquisitions_total.saturating_add(snap.live_lock_acquisitions_total);
            live_lock_contended_total =
                live_lock_contended_total.saturating_add(snap.live_lock_contended_total);
            recycle_scan_pops_total =
                recycle_scan_pops_total.saturating_add(snap.recycle_scan_pops_total);
            recycle_scan_walks_total =
                recycle_scan_walks_total.saturating_add(snap.recycle_scan_walks_total);
            allocator_ids.push(snap.allocator_id);
        }

        out.push(SourceNatPoolStatus {
            rule_name: first_prefix.name.clone(),
            pool_name: pool_name.to_string(),
            address_count,
            port_low: first_prefix.port_allocator.port_low,
            port_high: first_prefix.port_allocator.port_high,
            persistent_nat: false,
            persistent_nat_permit_any_remote_host: false,
            persistent_nat_permit: String::new(),
            persistent_nat_inactivity_timeout: 0,
            live_flows,
            used_ports,
            persistent_leases,
            max_tracked_flows,
            allocations_total,
            reuses_total,
            exhaustion_total,
            idle_lease_import_capacity_total,
            allocator_id: combine_allocator_ids(&mut allocator_ids),
            persistent_admitted_total,
            persistent_declined_total,
            flow_shard_lock_acquisitions_total,
            flow_shard_lock_contended_total,
            live_write_lock_acquisitions_total,
            live_write_lock_contended_total,
            live_lock_acquisitions_total,
            live_lock_contended_total,
            recycle_scan_pops_total,
            recycle_scan_walks_total,
            ..SourceNatPoolStatus::default()
        });
    }

    out
}

fn combine_allocator_ids(ids: &mut [u64]) -> u64 {
    if ids.len() == 1 {
        return ids[0];
    }
    // Sort before hashing so reordering rule-sets that share a pool never
    // changes the combined identity or causes a spurious exhaustion rebase.
    ids.sort_unstable();
    // FNV-1a 64-bit over the sorted allocator IDs: stable across polls when
    // no allocator rebuilds, changes whenever any participating prefix
    // rebuilds (so natpoolalarm silently rebases its exhaustion counter).
    // Never returns 0 (the legacy-helper sentinel).
    let mut hash: u64 = 0xcbf29ce484222325;
    for &id in ids.iter() {
        for b in id.to_le_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    if hash == 0 { 1 } else { hash }
}

#[cfg(test)]
mod tests_20909 {
    use super::*;
    use crate::nat::source::{parse_source_nat_rules, PersistentNatPermit};
    use crate::protocol::SourceNATRuleSnapshot;

    #[test]
    fn shared_pool_rules_snapshot_allocator_once_per_projection_20909() {
        let shared_a = SourceNATRuleSnapshot {
            name: "r-shared-a".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            pool_name: "p-shared".to_string(),
            pool_addresses: vec!["203.0.113.10".to_string()],
            port_low: 10000,
            port_high: 10063,
            persistent_nat: true,
            persistent_nat_permit: "target-host".to_string(),
            persistent_nat_inactivity_timeout: 300,
            ..SourceNATRuleSnapshot::default()
        };
        let shared_b = SourceNATRuleSnapshot {
            name: "r-shared-b".to_string(),
            from_zone: "dmz".to_string(),
            to_zone: "untrust".to_string(),
            pool_name: "p-shared".to_string(),
            pool_addresses: vec!["203.0.113.10".to_string()],
            port_low: 10000,
            port_high: 10063,
            persistent_nat: true,
            persistent_nat_permit: "target-host-port".to_string(),
            persistent_nat_inactivity_timeout: 600,
            ..SourceNATRuleSnapshot::default()
        };
        let indep = SourceNATRuleSnapshot {
            name: "r-indep".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            pool_name: "p-indep".to_string(),
            pool_addresses: vec!["203.0.113.11".to_string()],
            port_low: 20000,
            port_high: 20063,
            ..SourceNATRuleSnapshot::default()
        };

        let rules = parse_source_nat_rules(&[shared_a, shared_b, indep]);
        assert_eq!(rules.len(), 3);
        assert!(
            rules[0].pool_allocator.same_allocator(&rules[1].pool_allocator),
            "r-shared-a and r-shared-b must share one PortAllocator"
        );
        assert!(
            !rules[0].pool_allocator.same_allocator(&rules[2].pool_allocator),
            "r-indep must own a distinct PortAllocator"
        );

        let before_shared = rules[0].pool_allocator.debug_snapshot_calls();
        let before_indep = rules[2].pool_allocator.debug_snapshot_calls();

        let rows = source_nat_pool_statuses(&rules);
        assert_eq!(rows.len(), 3);

        // Exactly 1 snapshot for the shared allocator and 1 for the independent allocator (2 total).
        assert_eq!(
            rules[0].pool_allocator.debug_snapshot_calls() - before_shared,
            1,
            "shared allocator must be snapshotted exactly once across sharing rules"
        );
        assert_eq!(
            rules[2].pool_allocator.debug_snapshot_calls() - before_indep,
            1,
            "independent allocator must be snapshotted once"
        );

        // Rule-specific metadata remains distinct while shared allocator gauges agree.
        assert_eq!(rows[0].rule_name, "r-shared-a");
        assert_eq!(rows[1].rule_name, "r-shared-b");
        assert_eq!(rows[2].rule_name, "r-indep");
        assert_eq!(
            rows[0].persistent_nat_permit,
            PersistentNatPermit::TargetHost.as_wire()
        );
        assert_eq!(
            rows[1].persistent_nat_permit,
            PersistentNatPermit::TargetHostPort.as_wire()
        );
        assert_eq!(rows[0].persistent_nat_inactivity_timeout, 300);
        assert_eq!(rows[1].persistent_nat_inactivity_timeout, 600);
        assert_eq!(rows[0].allocator_id, rows[1].allocator_id);
        assert_ne!(rows[0].allocator_id, rows[2].allocator_id);
        assert_eq!(rows[0].used_ports, rows[1].used_ports);
        assert_eq!(rows[0].live_flows, rows[1].live_flows);
        assert_eq!(rows[0].max_tracked_flows, rows[1].max_tracked_flows);
    }
}
