//! Coordinator dispatch for CGNAT PBA HA block lease sync (paged + empty
//! full-set flush), non-blocking RFC 8158 attribution log draining / direct
//! interim streaming / test-logging, and live two-pass NAT consistency
//! auditing (#19581).

use super::super::monotonic_nanos;
use super::Coordinator;
use crate::nat::{NatLogEvent, PbaBlockSyncRecord, SourceNatRule};
use crate::protocol::{NatConsistencyReportWire, NatConsistencyViolationWire};
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr};

/// Default per-page limit for paged `pba_sync_export` so control-socket JSON
/// responses always stay safely under `MAX_CONTROL_RESPONSE_BYTES` (Seat 2 #9).
pub(crate) const PBA_SYNC_EXPORT_DEFAULT_PAGE: usize = 2048;

fn is_cgnat_pool_rule(r: &SourceNatRule) -> bool {
    r.pool_mode && r.pool_failure.is_none() && !r.off && !r.lenient_match_dropped
}

impl Coordinator {
    /// Export active and hold-down PBA block leases across every distinct pool
    /// allocator with deterministic paging `(records, more, next_cursor)`.
    pub(crate) fn export_pba_leases_paged(
        &self,
        cursor: u32,
        limit: u32,
    ) -> (Vec<(String, PbaBlockSyncRecord)>, bool, u32) {
        let now_ns = monotonic_nanos();
        let page_limit = if limit == 0 {
            PBA_SYNC_EXPORT_DEFAULT_PAGE
        } else {
            (limit as usize).min(PBA_SYNC_EXPORT_DEFAULT_PAGE)
        };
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
        // Deterministic ordering across pages.
        all.sort_by(|(pa, a), (pb, b)| {
            pa.cmp(pb)
                .then_with(|| a.external_ip.cmp(&b.external_ip))
                .then_with(|| a.port_low.cmp(&b.port_low))
                .then_with(|| a.subscriber_ip.cmp(&b.subscriber_ip))
                .then_with(|| a.routing_scope.cmp(&b.routing_scope))
        });
        let start = cursor as usize;
        if start >= all.len() {
            return (Vec::new(), false, 0);
        }
        let end = (start + page_limit).min(all.len());
        let more = end < all.len();
        let next_cursor = if more { end as u32 } else { 0 };
        (all[start..end].to_vec(), more, next_cursor)
    }

    /// Import HA-replicated PBA block leases onto the standby dataplane. When
    /// `records` is empty, clears stale `imported == true` leases on every PBA
    /// pool so last-block frees on the primary cannot resurrect zombie leases
    /// on the standby (Seat 2 #10).
    pub(crate) fn import_pba_leases(&self, records: &[(String, PbaBlockSyncRecord)]) -> u64 {
        let now_ns = monotonic_nanos();
        if records.is_empty() {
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
        imported
    }

    /// Drain non-blocking RFC 8158 attribution events from every distinct pool
    /// allocator's sharded event ring, returning `(events, emitted_total, dropped_total)`.
    pub(crate) fn drain_nat_logs(&self, max: usize) -> (Vec<(String, NatLogEvent)>, u64, u64) {
        let now_ns = monotonic_nanos();
        let limit = if max == 0 { 2048 } else { max };
        let mut seen = HashSet::new();
        let mut events = Vec::new();
        let mut emitted = 0u64;
        let mut dropped = 0u64;
        for rule in &self.forwarding.source_nat_rules {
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
            if events.len() < limit {
                let remaining = limit - events.len();
                for ev in rule.pool_allocator.drain_nat_logs(remaining) {
                    events.push((rule.pool_name.clone(), ev));
                }
            }
        }
        (events, emitted, dropped)
    }

    /// Stream `block-active` interim attribution records directly from every
    /// active PBA block without dumping through the fixed-capacity `NatLogRing` (m1).
    pub(crate) fn snapshot_nat_log_interim(&self) -> (Vec<(String, NatLogEvent)>, u64, u64) {
        let now_ns = monotonic_nanos();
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
        (events, emitted, dropped)
    }

    /// Emit one synthetic attribution log event on the first active pool (or
    /// synthetic fallback) for `request security nat test-logging` (#19581).
    pub(crate) fn emit_nat_test_log(&self) -> (Vec<(String, NatLogEvent)>, u64, u64) {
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
        let transient = pass1_violations
            .len()
            .saturating_sub(persistent.len()) as u32;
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
