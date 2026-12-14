//! Coordinator dispatch for CGNAT PBA HA block lease sync (paged + empty
//! full-set flush), non-blocking RFC 8158 attribution log draining / direct
//! interim streaming / test-logging, and live two-pass NAT consistency
//! auditing (#19581).

use super::super::monotonic_nanos;
use super::Coordinator;
use crate::nat::{NatLogEvent, PbaBlockSyncRecord, SourceNatRule};
use crate::protocol::{NatConsistencyReportWire, NatConsistencyViolationWire};
use rustc_hash::FxHashSet;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

/// Default per-page limit for paged `pba_sync_export` so control-socket JSON
/// responses always stay safely under `MAX_CONTROL_RESPONSE_BYTES` (Seat 2 #9).
pub(crate) const PBA_SYNC_EXPORT_DEFAULT_PAGE: usize = 2048;

/// Default and maximum per-page limit for paged `nat_log_interim` so interim
/// attribution snapshots stay strictly below `MAX_CONTROL_RESPONSE_BYTES`
/// regardless of active-block population (#19749).
pub(crate) const NAT_LOG_INTERIM_DEFAULT_PAGE: usize = 2048;

/// Bounded lifetime (30s) for multi-page CGNAT export snapshots (#19743, #19749).
const PBA_EXPORT_SNAPSHOT_TTL_NS: u64 = 30_000_000_000;
const NAT_LOG_INTERIM_SNAPSHOT_TTL_NS: u64 = 30_000_000_000;

pub(in crate::afxdp) struct PbaExportSnapshot {
    created_at_ns: u64,
    records: Vec<(String, PbaBlockSyncRecord)>,
}

pub(in crate::afxdp) struct NatLogInterimSnapshot {
    created_at_ns: u64,
    emitted: u64,
    dropped: u64,
    events: Vec<(String, NatLogEvent)>,
}

pub(in crate::afxdp) type PbaImportKey = (IpAddr, u16, u16, IpAddr, u32);
pub(in crate::afxdp) type PbaImportSnapshotSeen = HashMap<String, FxHashSet<PbaImportKey>>;

fn is_cgnat_pool_rule(r: &SourceNatRule) -> bool {
    r.pool_mode && r.pool_failure.is_none() && !r.off && !r.lenient_match_dropped
}

impl Coordinator {
    /// Export active and hold-down PBA block leases across every distinct pool
    /// allocator with snapshot-isolated deterministic paging
    /// `(records, more, next_cursor)` (#19743).
    pub(crate) fn export_pba_leases_paged(
        &mut self,
        cursor: u32,
        limit: u32,
    ) -> (Vec<(String, PbaBlockSyncRecord)>, bool, u32) {
        self.export_pba_leases_paged_at(cursor, limit, monotonic_nanos())
    }

    pub(crate) fn export_pba_leases_paged_at(
        &mut self,
        cursor: u32,
        limit: u32,
        now_ns: u64,
    ) -> (Vec<(String, PbaBlockSyncRecord)>, bool, u32) {
        let page_limit = if limit == 0 {
            PBA_SYNC_EXPORT_DEFAULT_PAGE
        } else {
            (limit as usize).min(PBA_SYNC_EXPORT_DEFAULT_PAGE)
        };
        if cursor == 0 {
            let mut seen = HashSet::new();
            let mut all = Vec::new();
            for rule in &self.forwarding.source_nat_rules {
                if !is_cgnat_pool_rule(rule) || !rule.pool_allocator.is_pba_enabled() {
                    continue;
                }
                if !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                    continue;
                }
                let _ = rule.pool_allocator.sweep_pba_expired(now_ns);
                for rec in rule.pool_allocator.export_pba_leases(now_ns) {
                    all.push((rule.pool_name.clone(), rec));
                }
            }
            all.sort_by(|(pa, a), (pb, b)| {
                pa.cmp(pb)
                    .then_with(|| a.external_ip.cmp(&b.external_ip))
                    .then_with(|| a.port_low.cmp(&b.port_low))
                    .then_with(|| a.subscriber_ip.cmp(&b.subscriber_ip))
                    .then_with(|| a.routing_scope.cmp(&b.routing_scope))
            });
            if all.len() <= page_limit {
                self.pba_export_snapshot = None;
                return (all, false, 0);
            }
            let page = all[..page_limit].to_vec();
            self.pba_export_snapshot = Some(PbaExportSnapshot {
                created_at_ns: now_ns,
                records: all,
            });
            return (page, true, page_limit as u32);
        }

        let Some(snap) = self.pba_export_snapshot.as_ref() else {
            return (Vec::new(), false, 0);
        };
        if now_ns.saturating_sub(snap.created_at_ns) > PBA_EXPORT_SNAPSHOT_TTL_NS {
            self.pba_export_snapshot = None;
            return (Vec::new(), false, 0);
        }
        let start = cursor as usize;
        if start >= snap.records.len() {
            self.pba_export_snapshot = None;
            return (Vec::new(), false, 0);
        }
        let elapsed_ns = now_ns.saturating_sub(snap.created_at_ns);
        let end = (start + page_limit).min(snap.records.len());
        let more = end < snap.records.len();
        let next_cursor = if more { end as u32 } else { 0 };
        let page: Vec<(String, PbaBlockSyncRecord)> = snap.records[start..end]
            .iter()
            .map(|(pool, rec)| {
                let mut aged = rec.clone();
                aged.remaining_active_ns = aged.remaining_active_ns.saturating_sub(elapsed_ns);
                aged.remaining_hold_down_ns =
                    aged.remaining_hold_down_ns.saturating_sub(elapsed_ns);
                (pool.clone(), aged)
            })
            .collect();
        if !more {
            self.pba_export_snapshot = None;
        }
        (page, more, next_cursor)
    }

    /// Import HA-replicated PBA block leases onto the standby dataplane. When
    /// `snapshot_begin`/`snapshot_end` bracket a full-set import (possibly
    /// spanning multiple 2048-record chunks), omitted idle `imported == true`
    /// leases across all PBA pools are pruned ONLY after the final chunk
    /// arrives (#19744). Legacy callers omitting both flags retain empty-flush
    /// + nonempty-upsert compatibility.
    pub(crate) fn import_pba_leases(
        &mut self,
        records: &[(String, PbaBlockSyncRecord)],
        snapshot_begin: bool,
        snapshot_end: bool,
    ) -> u64 {
        let now_ns = monotonic_nanos();
        if snapshot_begin {
            self.pba_import_snapshot_seen = Some(HashMap::new());
        }
        if records.is_empty() && !snapshot_begin && !snapshot_end {
            self.pba_import_snapshot_seen = None;
            let mut seen = HashSet::new();
            let mut cleared = 0u64;
            for rule in &self.forwarding.source_nat_rules {
                if !is_cgnat_pool_rule(rule) || !rule.pool_allocator.is_pba_enabled() {
                    continue;
                }
                if !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                    continue;
                }
                cleared += rule.pool_allocator.clear_imported_pba_leases();
            }
            return cleared;
        }
        let mut imported = 0u64;
        for (pool_name, rec) in records {
            if let Some(ref mut seen_map) = self.pba_import_snapshot_seen {
                seen_map.entry(pool_name.clone()).or_default().insert((
                    rec.external_ip,
                    rec.port_low,
                    rec.port_high,
                    rec.subscriber_ip,
                    rec.routing_scope,
                ));
            }
            let Some(rule) = self
                .forwarding
                .source_nat_rules
                .iter()
                .find(|r| is_cgnat_pool_rule(r) && r.pool_name == *pool_name)
            else {
                continue;
            };
            imported += rule
                .pool_allocator
                .import_pba_leases(std::slice::from_ref(rec), now_ns);
        }
        if snapshot_end {
            if let Some(seen_map) = self.pba_import_snapshot_seen.take() {
                let empty_set: FxHashSet<PbaImportKey> = FxHashSet::default();
                let mut visited_allocs = HashSet::new();
                for rule in &self.forwarding.source_nat_rules {
                    if !is_cgnat_pool_rule(rule) || !rule.pool_allocator.is_pba_enabled() {
                        continue;
                    }
                    if !visited_allocs.insert(rule.pool_allocator.debug_shared_identity()) {
                        continue;
                    }
                    let keep = seen_map.get(&rule.pool_name).unwrap_or(&empty_set);
                    let _ = rule.pool_allocator.prune_imported_pba_leases_not_in(keep);
                }
            }
        }
        imported
    }

    /// Drain non-blocking RFC 8158 attribution events from every distinct pool
    /// allocator's sharded event ring, returning `(events, emitted_total, dropped_total)`.
    ///
    /// Uses a rotating start pool cursor plus a two-pass fair-share +
    /// work-conserving remainder budget so a continuously busy first pool can
    /// never starve another pool's attribution events while preserving the
    /// overall `limit` response cap (#19748).
    pub(crate) fn drain_nat_logs(&mut self, max: usize) -> (Vec<(String, NatLogEvent)>, u64, u64) {
        let now_ns = monotonic_nanos();
        let limit = if max == 0 { 2048 } else { max };
        let mut seen = HashSet::new();
        let mut eligible = Vec::new();
        let mut emitted = 0u64;
        let mut dropped = 0u64;
        for (idx, rule) in self.forwarding.source_nat_rules.iter().enumerate() {
            if !is_cgnat_pool_rule(rule) {
                continue;
            }
            if !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                continue;
            }
            let _ = rule.pool_allocator.sweep_pba_expired(now_ns);
            let snap = rule.pool_allocator.pba_snapshot();
            emitted = emitted.saturating_add(snap.natlog_events_emitted_total);
            dropped = dropped.saturating_add(snap.natlog_events_dropped_total);
            eligible.push(idx);
        }
        if eligible.is_empty() {
            return (Vec::new(), emitted, dropped);
        }

        let start = self.nat_log_drain_cursor % eligible.len();
        self.nat_log_drain_cursor = self.nat_log_drain_cursor.wrapping_add(1);
        let fair_share = (limit / eligible.len()).max(1);
        let mut events = Vec::with_capacity(limit.min(512));

        // Pass 1: fair bounded share per pool in rotated order.
        for offset in 0..eligible.len() {
            if events.len() >= limit {
                break;
            }
            let rule =
                &self.forwarding.source_nat_rules[eligible[(start + offset) % eligible.len()]];
            let budget = fair_share.min(limit - events.len());
            for ev in rule.pool_allocator.drain_nat_logs(budget) {
                events.push((rule.pool_name.clone(), ev));
            }
        }

        // Pass 2: work-conserving remainder across pools in rotated order.
        if events.len() < limit {
            for offset in 0..eligible.len() {
                if events.len() >= limit {
                    break;
                }
                let rule =
                    &self.forwarding.source_nat_rules[eligible[(start + offset) % eligible.len()]];
                let remaining = limit - events.len();
                for ev in rule.pool_allocator.drain_nat_logs(remaining) {
                    events.push((rule.pool_name.clone(), ev));
                }
            }
        }

        (events, emitted, dropped)
    }

    /// Stream `block-active` interim attribution records directly from every
    /// active PBA block using snapshot-isolated bounded paging so large
    /// populations never exceed `MAX_CONTROL_RESPONSE_BYTES` and inter-page
    /// churn never skips or duplicates blocks (#19581, #19749).
    pub(crate) fn snapshot_nat_log_interim_paged(
        &mut self,
        cursor: u32,
        limit: u32,
    ) -> (Vec<(String, NatLogEvent)>, u64, u64, bool, u32) {
        self.snapshot_nat_log_interim_paged_at(cursor, limit, monotonic_nanos())
    }

    pub(crate) fn snapshot_nat_log_interim_paged_at(
        &mut self,
        cursor: u32,
        limit: u32,
        now_ns: u64,
    ) -> (Vec<(String, NatLogEvent)>, u64, u64, bool, u32) {
        let page_size = if limit == 0 {
            NAT_LOG_INTERIM_DEFAULT_PAGE
        } else {
            (limit as usize).min(NAT_LOG_INTERIM_DEFAULT_PAGE)
        };
        if cursor == 0 {
            let mut seen = HashSet::new();
            let mut events = Vec::new();
            let mut emitted = 0u64;
            let mut dropped = 0u64;
            for rule in &self.forwarding.source_nat_rules {
                if !is_cgnat_pool_rule(rule) || !rule.pool_allocator.is_pba_enabled() {
                    continue;
                }
                if !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                    continue;
                }
                let snap = rule.pool_allocator.pba_snapshot();
                emitted = emitted.saturating_add(snap.natlog_events_emitted_total);
                dropped = dropped.saturating_add(snap.natlog_events_dropped_total);
                for ev in rule.pool_allocator.snapshot_interim_nat_logs(now_ns) {
                    events.push((rule.pool_name.clone(), ev));
                }
            }
            events.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.external_ip().cmp(&b.1.external_ip()))
                    .then_with(|| a.1.port_low.cmp(&b.1.port_low))
                    .then_with(|| a.1.port_high.cmp(&b.1.port_high))
                    .then_with(|| a.1.subscriber_ip().cmp(&b.1.subscriber_ip()))
                    .then_with(|| a.1.routing_scope.cmp(&b.1.routing_scope))
            });
            self.nat_log_interim_snapshot = Some(NatLogInterimSnapshot {
                created_at_ns: now_ns,
                emitted,
                dropped,
                events,
            });
        } else if let Some(ref snap) = self.nat_log_interim_snapshot {
            if now_ns.saturating_sub(snap.created_at_ns) > NAT_LOG_INTERIM_SNAPSHOT_TTL_NS {
                self.nat_log_interim_snapshot = None;
            }
        }

        let Some(ref snap) = self.nat_log_interim_snapshot else {
            return (Vec::new(), 0, 0, false, 0);
        };
        let emitted = snap.emitted;
        let dropped = snap.dropped;
        let start = cursor as usize;
        if start >= snap.events.len() {
            self.nat_log_interim_snapshot = None;
            return (Vec::new(), emitted, dropped, false, 0);
        }
        let end = (start + page_size).min(snap.events.len());
        let more = end < snap.events.len();
        let next_cursor = if more { end as u32 } else { 0 };
        let page = snap.events[start..end].to_vec();
        if !more {
            self.nat_log_interim_snapshot = None;
        }
        (page, emitted, dropped, more, next_cursor)
    }

    /// Emit one synthetic attribution log event on the first active pool (or
    /// synthetic fallback) for `request security nat test-logging` (#19581).
    pub(crate) fn emit_nat_test_log(&mut self) -> (Vec<(String, NatLogEvent)>, u64, u64) {
        let now_ns = monotonic_nanos();
        for rule in &self.forwarding.source_nat_rules {
            if !is_cgnat_pool_rule(rule) {
                continue;
            }
            let _ = rule.pool_allocator.emit_test_nat_log(now_ns);
            return self.drain_nat_logs(64);
        }
        let ev = NatLogEvent::new(
            crate::nat::NatLogKind::BlockActive,
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            0,
            1024,
            1087,
            0,
            now_ns,
        );
        (vec![("default".to_string(), ev)], 1, 0)
    }

    /// Live two-pass NAT consistency audit (`show security nat consistency`, #19581).
    pub(crate) fn audit_nat_consistency(&self) -> NatConsistencyReportWire {
        let run_pass = || {
            let mut seen = HashSet::new();
            let mut pools_audited = 0u32;
            let mut active_sessions = 0u64;
            let mut allocated_ports = 0u64;
            let mut active_pba_blocks = 0u64;
            let mut quarantined_blocks = 0u64;
            let mut pcp_pins = 0u64;
            let mut violations: Vec<NatConsistencyViolationWire> = Vec::new();
            for rule in &self.forwarding.source_nat_rules {
                if !is_cgnat_pool_rule(rule) {
                    continue;
                }
                if !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                    continue;
                }
                pools_audited += 1;
                let summary = rule.pool_allocator.audit_consistency(&rule.pool_name);
                active_sessions = active_sessions.saturating_add(summary.live_flows);
                allocated_ports = allocated_ports.saturating_add(summary.allocated_ports);
                active_pba_blocks = active_pba_blocks.saturating_add(summary.active_pba_blocks);
                quarantined_blocks = quarantined_blocks.saturating_add(summary.quarantined_blocks);
                pcp_pins = pcp_pins.saturating_add(summary.pcp_pins);
                for (check, detail) in summary.violations {
                    violations.push(NatConsistencyViolationWire {
                        check,
                        pool_name: rule.pool_name.clone(),
                        detail,
                    });
                }
            }
            (
                pools_audited,
                active_sessions,
                allocated_ports,
                active_pba_blocks,
                quarantined_blocks,
                pcp_pins,
                violations,
            )
        };

        let (_, _, _, _, _, _, pass1_violations) = run_pass();
        if pass1_violations.is_empty() {
            let (pools, sessions, ports, blocks, quar, pcp, v2) = run_pass();
            return NatConsistencyReportWire {
                consistent: v2.is_empty(),
                pools_audited: pools as u64,
                active_sessions: sessions,
                allocated_ports: ports,
                active_pba_blocks: blocks,
                quarantined_blocks: quar,
                pcp_pins: pcp,
                transient_findings: 0,
                violations: v2,
            };
        }

        // Second pass to separate live concurrent worker churn from persistent drift.
        let pass1_keys: BTreeSet<(String, String)> = pass1_violations
            .iter()
            .map(|v| (v.check.clone(), v.pool_name.clone()))
            .collect();
        let (pools, sessions, ports, blocks, quar, pcp, pass2_violations) = run_pass();
        let persistent: Vec<NatConsistencyViolationWire> = pass2_violations
            .into_iter()
            .filter(|v| pass1_keys.contains(&(v.check.clone(), v.pool_name.clone())))
            .collect();
        let transient = pass1_violations.len().saturating_sub(persistent.len()) as u32;
        NatConsistencyReportWire {
            consistent: persistent.is_empty(),
            pools_audited: pools as u64,
            active_sessions: sessions,
            allocated_ports: ports,
            active_pba_blocks: blocks,
            quarantined_blocks: quar,
            pcp_pins: pcp,
            transient_findings: transient as u64,
            violations: persistent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::{
        InterfaceNatAllocators, NatHolder, NatScopeCtx, SourceNatLookup,
        match_source_nat_result_for_tuple, parse_source_nat_rules, release_source_nat_allocation,
    };
    use crate::protocol::SourceNATRuleSnapshot;
    use crate::session::SessionKey;
    use std::net::Ipv4Addr;

    fn make_pba_coordinator(
        pool_name: &str,
        ext_ip: &str,
        port_low: u16,
        port_high: u16,
        block_size: u16,
        hold_down_secs: u32,
        active_timeout_secs: u32,
    ) -> Coordinator {
        let mut coord = Coordinator::new();
        let snap = SourceNATRuleSnapshot {
            rule_set: "rs-cgnat".into(),
            name: format!("r-{pool_name}"),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: pool_name.into(),
            pool_addresses: vec![format!("{ext_ip}/32")],
            port_low,
            port_high,
            pba_block_size: block_size,
            pba_max_blocks_per_host: 1,
            pba_active_block_timeout_secs: active_timeout_secs,
            pba_block_hold_down_secs: hold_down_secs,
            ..Default::default()
        };
        coord.forwarding.source_nat_rules = parse_source_nat_rules(&[snap]);
        coord
    }

    #[test]
    fn pba_paged_export_snapshot_survives_inter_page_expiry_without_skip_19743() {
        let mut coord = make_pba_coordinator("pba1", "203.0.113.10", 1024, 3072, 1, 5, 0);
        let iface_allocs = InterfaceNatAllocators::default();
        let scope = NatScopeCtx::default();
        let t0 = 10_000_000_000u64;

        // Allocate 2049 distinct 1-port PBA blocks across 2049 subscribers.
        let mut first_key = None;
        let mut first_nat = None;
        for idx in 0..2049u32 {
            let sub = IpAddr::V4(Ipv4Addr::new(100, 64, (idx >> 8) as u8, (idx & 0xff) as u8));
            let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
            let mut counter = None;
            let SourceNatLookup::Matched(nat) = match_source_nat_result_for_tuple(
                &iface_allocs,
                &coord.forwarding.source_nat_rules,
                &scope,
                "trust",
                "untrust",
                sub,
                dst,
                Some(17),
                40000,
                53,
                None,
                None,
                t0,
                false,
                false,
                NatHolder::Untracked,
                &mut counter,
            ) else {
                panic!("PBA allocation {idx} failed");
            };
            if nat.rewrite_src_port == Some(1024) {
                first_key = Some(SessionKey {
                    addr_family: libc::AF_INET as u8,
                    protocol: 17,
                    src_ip: sub,
                    dst_ip: dst,
                    src_port: 40000,
                    dst_port: 53,
                    discriminator: Default::default(),
                    routing_domain: 0,
                });
                first_nat = Some(nat);
            }
        }
        // Release the lowest-port block (port 1024) at t0 -> enters 5s hold-down.
        let k0 = first_key.expect("port 1024 allocated");
        let n0 = first_nat.expect("port 1024 nat decision");
        assert!(release_source_nat_allocation(
            &iface_allocs,
            &coord.forwarding.source_nat_rules,
            &k0,
            n0,
            false,
            t0,
        ));

        // Page 1 at t0 + 1s (before port 1024's hold-down expires): 2048 leases.
        let (page1, more1, cursor1) = coord.export_pba_leases_paged_at(0, 2048, t0 + 1_000_000_000);
        assert_eq!(page1.len(), 2048);
        assert!(more1);
        assert_eq!(cursor1, 2048);

        // Before page 2, port 1024's 5s hold-down expires at t0 + 6s and is swept!
        let swept = coord.forwarding.source_nat_rules[0]
            .pool_allocator
            .sweep_pba_expired(t0 + 6_000_000_000);
        assert_eq!(
            swept, 1,
            "lowest-key hold-down block must expire between pages"
        );

        // Page 2 MUST still deliver the 2049th live lease (port 3072) instead of
        // returning empty because the live vector shrank to 2048!
        let (page2, more2, cursor2) =
            coord.export_pba_leases_paged_at(cursor1, 2048, t0 + 6_000_000_000);
        assert_eq!(
            page2.len(),
            1,
            "tail live lease must not be skipped on inter-page expiry"
        );
        assert!(!more2);
        assert_eq!(cursor2, 0);
        assert!(
            coord.pba_export_snapshot.is_none(),
            "snapshot must be released on final page"
        );

        // Verify exact 2049 unique ports (1024..=3072) across page1 + page2.
        let mut seen_ports = HashSet::new();
        for (_, rec) in page1.into_iter().chain(page2.into_iter()) {
            assert!(
                seen_ports.insert(rec.port_low),
                "duplicate port {}",
                rec.port_low
            );
        }
        assert_eq!(seen_ports.len(), 2049);
        assert!(
            seen_ports.contains(&3072),
            "tail live block 3072 must be exported"
        );

        // Verify snapshot TTL expires abandoned cursors cleanly.
        let (_, more_ttl, cur_ttl) = coord.export_pba_leases_paged_at(0, 1024, t0 + 7_000_000_000);
        assert!(more_ttl);
        let (after_ttl, more_after, _) = coord.export_pba_leases_paged_at(
            cur_ttl,
            1024,
            t0 + 7_000_000_000 + PBA_EXPORT_SNAPSHOT_TTL_NS + 1,
        );
        assert!(after_ttl.is_empty() && !more_after);
        assert!(coord.pba_export_snapshot.is_none());
    }

    #[test]
    fn pba_full_set_snapshot_prunes_vanished_blocks_across_chunks_and_pools_19744() {
        let mut standby = Coordinator::new();
        let snaps = vec![
            SourceNATRuleSnapshot {
                rule_set: "rs-cgnat".into(),
                name: "r-pool-a".into(),
                from_zone: "trust".into(),
                to_zone: "untrust".into(),
                pool_name: "pool-a".into(),
                pool_addresses: vec!["203.0.113.10/32".into()],
                port_low: 1024,
                port_high: 1151,
                pba_block_size: 64,
                pba_max_blocks_per_host: 2,
                pba_active_block_timeout_secs: 0,
                pba_block_hold_down_secs: 0,
                ..Default::default()
            },
            SourceNATRuleSnapshot {
                rule_set: "rs-cgnat".into(),
                name: "r-pool-b".into(),
                from_zone: "trust".into(),
                to_zone: "untrust".into(),
                pool_name: "pool-b".into(),
                pool_addresses: vec!["203.0.113.20/32".into()],
                port_low: 1024,
                port_high: 1151,
                pba_block_size: 64,
                pba_max_blocks_per_host: 2,
                pba_active_block_timeout_secs: 0,
                pba_block_hold_down_secs: 0,
                ..Default::default()
            },
        ];
        standby.forwarding.source_nat_rules = parse_source_nat_rules(&snaps);

        let rec = |pool: &str, sub_d: u8, ext_d: u8, lo: u16, hi: u16, generation: u64| {
            (
                pool.to_string(),
                PbaBlockSyncRecord {
                    subscriber_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, sub_d)),
                    routing_scope: 0,
                    external_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, ext_d)),
                    port_low: lo,
                    port_high: hi,
                    generation,
                    remaining_active_ns: 0,
                    remaining_hold_down_ns: 0,
                    state: 1,
                },
            )
        };

        let a1 = rec("pool-a", 1, 10, 1024, 1087, 1);
        let a2 = rec("pool-a", 2, 10, 1088, 1151, 2);
        let b1 = rec("pool-b", 3, 20, 1024, 1087, 1);

        // Initial full snapshot installs 2 blocks in pool-a and 1 block in pool-b.
        assert_eq!(
            standby.import_pba_leases(&[a1.clone(), a2.clone(), b1.clone()], true, true),
            3
        );
        assert_eq!(
            standby.forwarding.source_nat_rules[0]
                .pool_allocator
                .pba_snapshot()
                .pba_active_blocks,
            2
        );
        assert_eq!(
            standby.forwarding.source_nat_rules[1]
                .pool_allocator
                .pba_snapshot()
                .pba_active_blocks,
            1
        );

        // Nonempty full-set transition (2->1 in pool-a, 1->0 in pool-b):
        // a1 and b1 vanished on the primary with hold_down=0 and active_timeout=0.
        // Multi-chunk import: chunk 1 begins snapshot (no prune yet), chunk 2 ends it.
        assert_eq!(standby.import_pba_leases(&[a2.clone()], true, false), 1);
        // Before snapshot_end, vanished blocks are NOT pruned yet.
        assert_eq!(
            standby.forwarding.source_nat_rules[0]
                .pool_allocator
                .pba_snapshot()
                .pba_active_blocks,
            2,
            "mid-snapshot must not prune before snapshot_end"
        );
        // Final chunk completes snapshot -> vanished a1 AND vanished b1 are pruned!
        assert_eq!(standby.import_pba_leases(&[], false, true), 0);
        let snap_a = standby.forwarding.source_nat_rules[0]
            .pool_allocator
            .pba_snapshot();
        let snap_b = standby.forwarding.source_nat_rules[1]
            .pool_allocator
            .pba_snapshot();
        assert_eq!(snap_a.pba_active_blocks, 1, "vanished a1 must be pruned");
        assert_eq!(
            snap_a.pba_subscribers, 1,
            "vanished a1 subscriber must be pruned"
        );
        assert_eq!(
            snap_b.pba_active_blocks, 0,
            "vanished b1 across pool-b must be pruned"
        );
        assert_eq!(
            snap_b.pba_subscribers, 0,
            "vanished b1 subscriber must be pruned"
        );
    }

    #[test]
    fn drain_nat_logs_fair_across_pools_without_starvation_19748() {
        let mut coord = Coordinator::new();
        let snaps = vec![
            SourceNATRuleSnapshot {
                rule_set: "rs-cgnat".into(),
                name: "r-pool-a".into(),
                from_zone: "trust".into(),
                to_zone: "untrust".into(),
                pool_name: "pool-a".into(),
                pool_addresses: vec!["198.51.100.1/32".into()],
                port_low: 1024,
                port_high: 2047,
                pba_block_size: 64,
                pba_max_blocks_per_host: 2,
                ..Default::default()
            },
            SourceNATRuleSnapshot {
                rule_set: "rs-cgnat".into(),
                name: "r-pool-b".into(),
                from_zone: "trust".into(),
                to_zone: "untrust".into(),
                pool_name: "pool-b".into(),
                pool_addresses: vec!["198.51.101.1/32".into()],
                port_low: 1024,
                port_high: 2047,
                pba_block_size: 64,
                pba_max_blocks_per_host: 2,
                ..Default::default()
            },
        ];
        coord.forwarding.source_nat_rules = parse_source_nat_rules(&snaps);

        // Queue >512 events in pool-a and 1 event in pool-b.
        let now = monotonic_nanos();
        for _ in 0..600 {
            let _ = coord.forwarding.source_nat_rules[0]
                .pool_allocator
                .emit_test_nat_log(now);
        }
        let _ = coord.forwarding.source_nat_rules[1]
            .pool_allocator
            .emit_test_nat_log(now);

        let (batch1, _, _) = coord.drain_nat_logs(512);
        assert_eq!(batch1.len(), 512, "work-conserving fill up to 512 cap");
        let pool_a_count = batch1.iter().filter(|(p, _)| p == "pool-a").count();
        let pool_b_count = batch1.iter().filter(|(p, _)| p == "pool-b").count();
        assert_eq!(
            pool_b_count, 1,
            "pool-b event must drain immediately without starvation"
        );
        assert_eq!(
            pool_a_count, 511,
            "pool-a uses remaining work-conserving budget"
        );

        // Sustained replenishment of pool-a (>512 events every tick) while pool-b
        // gets 1 event per tick: pool-b must continue draining every tick within
        // the 512 response cap.
        for tick in 0..3 {
            for _ in 0..600 {
                let _ = coord.forwarding.source_nat_rules[0]
                    .pool_allocator
                    .emit_test_nat_log(now);
            }
            let _ = coord.forwarding.source_nat_rules[1]
                .pool_allocator
                .emit_test_nat_log(now);
            let (batch, _, _) = coord.drain_nat_logs(512);
            assert!(batch.len() <= 512, "tick {tick}: response cap exceeded");
            assert_eq!(
                batch.iter().filter(|(p, _)| p == "pool-b").count(),
                1,
                "tick {tick}: pool-b must drain every tick despite saturated pool-a"
            );
        }
    }

    #[test]
    fn nat_log_interim_paged_snapshot_covers_all_active_blocks_19749() {
        let mut coord = Coordinator::new();
        let snaps = vec![
            SourceNATRuleSnapshot {
                rule_set: "rs-cgnat".into(),
                name: "r-pool-a".into(),
                from_zone: "trust".into(),
                to_zone: "untrust".into(),
                pool_name: "pool-a".into(),
                pool_addresses: vec!["198.51.100.1/32".into()],
                port_low: 1024,
                port_high: 4023,
                pba_block_size: 1,
                pba_max_blocks_per_host: 1,
                pba_active_block_timeout_secs: 60,
                pba_block_hold_down_secs: 0,
                ..Default::default()
            },
            SourceNATRuleSnapshot {
                rule_set: "rs-cgnat".into(),
                name: "r-pool-b".into(),
                from_zone: "trust".into(),
                to_zone: "untrust".into(),
                pool_name: "pool-b".into(),
                pool_addresses: vec!["198.51.101.1/32".into()],
                port_low: 1024,
                port_high: 4023,
                pba_block_size: 1,
                pba_max_blocks_per_host: 1,
                pba_active_block_timeout_secs: 60,
                pba_block_hold_down_secs: 0,
                ..Default::default()
            },
        ];
        coord.forwarding.source_nat_rules = parse_source_nat_rules(&snaps);

        // Install 2500 active 1-port blocks across two pools (1500 in pool-a, 1000 in pool-b).
        let t0 = 50_000_000_000u64;
        let mut leases = Vec::with_capacity(2500);
        for i in 0..1500u32 {
            let port = 1024 + i as u16;
            leases.push((
                "pool-a".to_string(),
                PbaBlockSyncRecord {
                    subscriber_ip: IpAddr::V4(Ipv4Addr::new(
                        10,
                        0,
                        ((i >> 8) & 0xff) as u8,
                        (i & 0xff) as u8,
                    )),
                    routing_scope: 0,
                    external_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                    port_low: port,
                    port_high: port,
                    generation: (i + 1) as u64,
                    remaining_active_ns: 60_000_000_000,
                    remaining_hold_down_ns: 0,
                    state: 1,
                },
            ));
        }
        for i in 0..1000u32 {
            let port = 1024 + i as u16;
            leases.push((
                "pool-b".to_string(),
                PbaBlockSyncRecord {
                    subscriber_ip: IpAddr::V4(Ipv4Addr::new(
                        10,
                        1,
                        ((i >> 8) & 0xff) as u8,
                        (i & 0xff) as u8,
                    )),
                    routing_scope: 0,
                    external_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1)),
                    port_low: port,
                    port_high: port,
                    generation: (i + 1) as u64,
                    remaining_active_ns: 60_000_000_000,
                    remaining_hold_down_ns: 0,
                    state: 1,
                },
            ));
        }
        assert_eq!(coord.import_pba_leases(&leases, true, true), 2500);

        // Page 1: capped at 2048 events.
        let (page1, _, _, more1, cur1) = coord.snapshot_nat_log_interim_paged_at(0, 0, t0);
        assert_eq!(page1.len(), NAT_LOG_INTERIM_DEFAULT_PAGE);
        assert!(more1);
        assert_eq!(cur1, NAT_LOG_INTERIM_DEFAULT_PAGE as u32);
        assert!(coord.nat_log_interim_snapshot.is_some());

        // Expire all live imported leases in pool-a between page 1 and page 2:
        // snapshot isolation must still deliver the remaining 452 blocks cleanly.
        let _ = coord.forwarding.source_nat_rules[0]
            .pool_allocator
            .clear_imported_pba_leases();

        let (page2, _, _, more2, cur2) =
            coord.snapshot_nat_log_interim_paged_at(cur1, 0, t0 + 1_000_000_000);
        assert_eq!(page2.len(), 2500 - NAT_LOG_INTERIM_DEFAULT_PAGE);
        assert!(!more2);
        assert_eq!(cur2, 0);
        assert!(
            coord.nat_log_interim_snapshot.is_none(),
            "snapshot must be freed once final page completes"
        );

        let mut seen = BTreeSet::new();
        for (pool, ev) in page1.into_iter().chain(page2.into_iter()) {
            assert!(
                seen.insert((pool.clone(), ev.port_low)),
                "duplicate interim block ({pool}, {})",
                ev.port_low
            );
        }
        assert_eq!(seen.len(), 2500);

        // Abandoned cursor expires cleanly after TTL.
        let (_, _, _, more_ttl, cur_ttl) =
            coord.snapshot_nat_log_interim_paged_at(0, 100, t0 + 2_000_000_000);
        assert!(more_ttl);
        let (after_ttl, _, _, more_after, _) = coord.snapshot_nat_log_interim_paged_at(
            cur_ttl,
            100,
            t0 + 2_000_000_000 + NAT_LOG_INTERIM_SNAPSHOT_TTL_NS + 1,
        );
        assert!(after_ttl.is_empty() && !more_after);
        assert!(coord.nat_log_interim_snapshot.is_none());
    }
}
