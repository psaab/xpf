//! Coordinator dispatch for CGNAT PBA HA block lease sync (paged + empty
//! full-set flush), non-blocking RFC 8158 attribution log draining / direct
//! interim streaming / test-logging, and live two-pass NAT consistency
//! auditing (#19581).

use super::super::monotonic_nanos;
use super::Coordinator;
use crate::nat::{
    NatAuditObjectKey, NatAuditViolation, NatLogEvent, PbaBlockSyncRecord, SourceNatRule,
};
use crate::protocol::{NatConsistencyReportWire, NatConsistencyViolationWire};
use rustc_hash::FxHashSet;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

/// Default per-page limit for paged `pba_sync_export` so control-socket JSON
/// responses always stay safely under `MAX_CONTROL_RESPONSE_BYTES` (Seat 2 #9).
pub(crate) const PBA_SYNC_EXPORT_DEFAULT_PAGE: usize = 2048;

/// Default and maximum per-page limit for paged `nat_log_interim` so interim
/// attribution snapshots stay strictly below `MAX_CONTROL_RESPONSE_BYTES`
/// regardless of active-block population (#19749).
pub(crate) const NAT_LOG_INTERIM_DEFAULT_PAGE: usize = 2048;

/// Bounded lifetime (30s) for multi-page CGNAT export/import snapshots
/// (#19743, #19744, #19749).
const PBA_EXPORT_SNAPSHOT_TTL_NS: u64 = 30_000_000_000;
const PBA_IMPORT_SNAPSHOT_TTL_NS: u64 = 30_000_000_000;
const NAT_LOG_INTERIM_SNAPSHOT_TTL_NS: u64 = 30_000_000_000;

pub(in crate::afxdp) struct PbaExportSnapshot {
    created_at_ns: u64,
    records: Vec<(Arc<str>, PbaBlockSyncRecord)>,
}

pub(in crate::afxdp) struct NatLogInterimSnapshot {
    created_at_ns: u64,
    emitted: u64,
    dropped: u64,
    events: Vec<(Arc<str>, NatLogEvent)>,
}

pub(in crate::afxdp) type PbaImportKey = (IpAddr, u16, u16, IpAddr, u32);

pub(in crate::afxdp) struct PbaImportSnapshot {
    created_at_ns: u64,
    seen: HashMap<String, FxHashSet<PbaImportKey>>,
}

fn is_cgnat_pool_rule(r: &SourceNatRule) -> bool {
    r.pool_mode && r.pool_failure.is_none() && !r.off && !r.lenient_match_dropped
}

/// Build one borrowed `pool_name -> first eligible SourceNatRule` index per
/// nonempty PBA import batch, preserving first-eligible duplicate-name
/// precedence and avoiding repeated O(B * R) scans (#19847).
fn build_first_eligible_cgnat_pool_index<'a, F>(
    rules: &'a [SourceNatRule],
    mut is_eligible: F,
) -> HashMap<&'a str, &'a SourceNatRule>
where
    F: FnMut(&SourceNatRule) -> bool,
{
    let mut index = HashMap::new();
    for rule in rules {
        if is_eligible(rule) {
            index.entry(rule.pool_name.as_str()).or_insert(rule);
        }
    }
    index
}

struct NatAuditPassSummary {
    pools_audited: u32,
    active_sessions: u64,
    allocated_ports: u64,
    active_pba_blocks: u64,
    quarantined_blocks: u64,
    pcp_pins: u64,
    violations: Vec<NatAuditViolation>,
}

/// Reconcile two consecutive consistency-audit passes under one symmetric rule:
/// only violations observed in BOTH passes for the same structured
/// `(check, pool_name, object)` identity are confirmed; pass-1-only and
/// pass-2-only observations are counted as transient (#19844).
fn reconcile_nat_audit_passes(
    pass1_violations: Vec<NatAuditViolation>,
    pass2: NatAuditPassSummary,
) -> NatConsistencyReportWire {
    let mut pass1_counts: HashMap<(String, String, NatAuditObjectKey), usize> = HashMap::new();
    for v in pass1_violations {
        *pass1_counts
            .entry((v.check, v.pool_name, v.object))
            .or_insert(0) += 1;
    }
    let mut persistent = Vec::new();
    let mut transient = 0u64;
    for v in pass2.violations {
        let key = (v.check.clone(), v.pool_name.clone(), v.object);
        if let Some(count) = pass1_counts.get_mut(&key)
            && *count > 0
        {
            *count -= 1;
            persistent.push(NatConsistencyViolationWire {
                check: v.check,
                pool_name: v.pool_name,
                detail: v.detail,
            });
        } else {
            transient = transient.saturating_add(1);
        }
    }
    for remaining in pass1_counts.into_values() {
        transient = transient.saturating_add(remaining as u64);
    }
    NatConsistencyReportWire {
        consistent: persistent.is_empty(),
        pools_audited: pass2.pools_audited as u64,
        active_sessions: pass2.active_sessions,
        allocated_ports: pass2.allocated_ports,
        active_pba_blocks: pass2.active_pba_blocks,
        quarantined_blocks: pass2.quarantined_blocks,
        pcp_pins: pass2.pcp_pins,
        transient_findings: transient,
        violations: persistent,
    }
}

impl Coordinator {
    /// Reclaim abandoned multi-page CGNAT export, interim, or import snapshots
    /// whose bounded 30s TTL has elapsed (#19743, #19744, #19749).
    pub(crate) fn sweep_expired_cgnat_snapshots(&mut self, now_ns: u64) {
        if let Some(ref snap) = self.pba_export_snapshot {
            if now_ns.saturating_sub(snap.created_at_ns) > PBA_EXPORT_SNAPSHOT_TTL_NS {
                self.pba_export_snapshot = None;
            }
        }
        if let Some(ref snap) = self.nat_log_interim_snapshot {
            if now_ns.saturating_sub(snap.created_at_ns) > NAT_LOG_INTERIM_SNAPSHOT_TTL_NS {
                self.nat_log_interim_snapshot = None;
            }
        }
        if let Some(ref snap) = self.pba_import_snapshot_seen {
            if now_ns.saturating_sub(snap.created_at_ns) > PBA_IMPORT_SNAPSHOT_TTL_NS {
                self.pba_import_snapshot_seen = None;
            }
        }
    }

    /// Drop all in-flight CGNAT paging snapshots unconditionally on teardown.
    pub(crate) fn clear_cgnat_snapshots(&mut self) {
        self.pba_export_snapshot = None;
        self.nat_log_interim_snapshot = None;
        self.pba_import_snapshot_seen = None;
    }

    #[cfg(test)]
    pub(crate) fn install_test_source_nat_rules(&mut self, rules: Vec<SourceNatRule>) {
        self.forwarding.source_nat_rules = rules;
    }

    #[cfg(test)]
    pub(crate) fn emit_nat_log_event_for_test(&self, rule_idx: usize, ev: NatLogEvent) {
        self.forwarding.source_nat_rules[rule_idx]
            .pool_allocator
            .emit_nat_log_event_for_test(ev);
    }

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
                let pool_arc: Arc<str> = Arc::from(rule.pool_name.as_str());
                for rec in rule.pool_allocator.export_pba_leases(now_ns) {
                    all.push((Arc::clone(&pool_arc), rec));
                }
            }
            all.sort_by(|(pa, a), (pb, b)| {
                pa.as_ref()
                    .cmp(pb.as_ref())
                    .then_with(|| a.external_ip.cmp(&b.external_ip))
                    .then_with(|| a.port_low.cmp(&b.port_low))
                    .then_with(|| a.subscriber_ip.cmp(&b.subscriber_ip))
                    .then_with(|| a.routing_scope.cmp(&b.routing_scope))
            });
            if all.len() <= page_limit {
                self.pba_export_snapshot = None;
                let page = all
                    .into_iter()
                    .map(|(pool, rec)| (pool.to_string(), rec))
                    .collect();
                return (page, false, 0);
            }
            let page = all[..page_limit]
                .iter()
                .map(|(pool, rec)| (pool.to_string(), rec.clone()))
                .collect();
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
                (pool.to_string(), aged)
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
    /// arrives (#19744). If a multipart transaction expires or is missing when
    /// a continuation/final chunk arrives, return an explicit error without
    /// upserting or pruning so the caller retains pending replay debt (#19846).
    /// Legacy callers omitting both flags retain empty-flush + nonempty-upsert
    /// compatibility.
    pub(crate) fn import_pba_leases(
        &mut self,
        records: &[(String, PbaBlockSyncRecord)],
        snapshot_begin: bool,
        snapshot_end: bool,
    ) -> Result<u64, String> {
        self.import_pba_leases_at(records, snapshot_begin, snapshot_end, monotonic_nanos())
    }

    pub(crate) fn import_pba_leases_at(
        &mut self,
        records: &[(String, PbaBlockSyncRecord)],
        snapshot_begin: bool,
        snapshot_end: bool,
        now_ns: u64,
    ) -> Result<u64, String> {
        self.import_pba_leases_with_predicate_at(
            records,
            snapshot_begin,
            snapshot_end,
            now_ns,
            is_cgnat_pool_rule,
        )
    }

    fn import_pba_leases_with_predicate_at<F>(
        &mut self,
        records: &[(String, PbaBlockSyncRecord)],
        snapshot_begin: bool,
        snapshot_end: bool,
        now_ns: u64,
        mut is_eligible: F,
    ) -> Result<u64, String>
    where
        F: FnMut(&SourceNatRule) -> bool,
    {
        if records.is_empty() && !snapshot_begin && !snapshot_end {
            self.pba_import_snapshot_seen = None;
            let mut seen = HashSet::new();
            let mut cleared = 0u64;
            for rule in &self.forwarding.source_nat_rules {
                if !is_eligible(rule) || !rule.pool_allocator.is_pba_enabled() {
                    continue;
                }
                if !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                    continue;
                }
                cleared += rule.pool_allocator.clear_imported_pba_leases();
            }
            return Ok(cleared);
        }
        if snapshot_begin {
            self.pba_import_snapshot_seen = Some(PbaImportSnapshot {
                created_at_ns: now_ns,
                seen: HashMap::new(),
            });
        } else if let Some(ref snap) = self.pba_import_snapshot_seen {
            if now_ns.saturating_sub(snap.created_at_ns) > PBA_IMPORT_SNAPSHOT_TTL_NS {
                self.pba_import_snapshot_seen = None;
                return Err("pba sync import snapshot transaction expired".to_string());
            }
        } else if snapshot_end {
            return Err("pba sync import snapshot transaction missing or expired".to_string());
        }
        let mut imported = 0u64;
        if !records.is_empty() {
            let pool_index = build_first_eligible_cgnat_pool_index(
                &self.forwarding.source_nat_rules,
                &mut is_eligible,
            );
            for (pool_name, rec) in records {
                if let Some(ref mut snap) = self.pba_import_snapshot_seen {
                    snap.seen.entry(pool_name.clone()).or_default().insert((
                        rec.external_ip,
                        rec.port_low,
                        rec.port_high,
                        rec.subscriber_ip,
                        rec.routing_scope,
                    ));
                }
                let Some(rule) = pool_index.get(pool_name.as_str()).copied() else {
                    continue;
                };
                imported += rule
                    .pool_allocator
                    .import_pba_leases(std::slice::from_ref(rec), now_ns);
            }
        }
        if snapshot_end {
            let Some(snap) = self.pba_import_snapshot_seen.take() else {
                return Err("pba sync import snapshot transaction missing or expired".to_string());
            };
            let empty_set: FxHashSet<PbaImportKey> = FxHashSet::default();
            let mut visited_allocs = HashSet::new();
            for rule in &self.forwarding.source_nat_rules {
                if !is_cgnat_pool_rule(rule) || !rule.pool_allocator.is_pba_enabled() {
                    continue;
                }
                if !visited_allocs.insert(rule.pool_allocator.debug_shared_identity()) {
                    continue;
                }
                let keep = snap.seen.get(&rule.pool_name).unwrap_or(&empty_set);
                let _ = rule.pool_allocator.prune_imported_pba_leases_not_in(keep);
            }
        }
        Ok(imported)
    }

    /// #20016: promote all HA-imported PBA block leases to locally authoritative
    /// on full RG activation so subsequent exports replicate inherited ACTIVE
    /// and HOLD_DOWN blocks back to a returning peer.
    pub(crate) fn promote_imported_pba_leases(&self) -> u64 {
        let mut seen = HashSet::new();
        let mut promoted = 0u64;
        for rule in &self.forwarding.source_nat_rules {
            if !is_cgnat_pool_rule(rule) || !rule.pool_allocator.is_pba_enabled() {
                continue;
            }
            if !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                continue;
            }
            promoted += rule.pool_allocator.promote_imported_pba_leases();
        }
        promoted
    }

    /// #20109: re-queue an undelivered `nat_log_drain` batch back to the front
    /// of each contributing pool's `NatLogRing` on control-response write error.
    /// Logs a warning for any record that could not be re-queued (e.g. removed
    /// pool or full shard).
    pub(crate) fn requeue_nat_logs(&self, batch: Vec<(String, NatLogEvent)>) -> usize {
        if batch.is_empty() {
            return 0;
        }
        let mut by_pool: HashMap<&str, &crate::nat::SourceNatRule> = HashMap::new();
        for rule in &self.forwarding.source_nat_rules {
            if is_cgnat_pool_rule(rule) {
                by_pool.entry(rule.pool_name.as_str()).or_insert(rule);
            }
        }
        let mut lost = 0usize;
        for (pool_name, ev) in batch.into_iter().rev() {
            if let Some(rule) = by_pool.get(pool_name.as_str()) {
                if !rule.pool_allocator.requeue_nat_log_front(ev) {
                    lost += 1;
                }
            } else {
                lost += 1;
            }
        }
        if lost > 0 {
            eprintln!(
                "xpf-dp: nat_log_drain write failure could not requeue {} attribution record(s) (#20109)",
                lost
            );
        }
        lost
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
                let pool_arc: Arc<str> = Arc::from(rule.pool_name.as_str());
                for ev in rule.pool_allocator.snapshot_interim_nat_logs(now_ns) {
                    events.push((Arc::clone(&pool_arc), ev));
                }
            }
            events.sort_by(|a, b| {
                a.0.as_ref()
                    .cmp(b.0.as_ref())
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
        let page: Vec<(String, NatLogEvent)> = snap.events[start..end]
            .iter()
            .map(|(pool, ev)| (pool.to_string(), *ev))
            .collect();
        if !more {
            self.nat_log_interim_snapshot = None;
        }
        (page, emitted, dropped, more, next_cursor)
    }

    /// Emit one synthetic attribution log event on the first active pool (or
    /// synthetic fallback) for `request security nat test-logging` (#19581).
    /// Returns the synthetic probe directly without touching or draining the
    /// live attribution ring so queued real events are never consumed or
    /// miscounted as test probes (#19845).
    pub(crate) fn emit_nat_test_log(&mut self) -> (Vec<(String, NatLogEvent)>, u64, u64) {
        let now_ns = monotonic_nanos();
        for rule in &self.forwarding.source_nat_rules {
            if !is_cgnat_pool_rule(rule) {
                continue;
            }
            let ev = rule.pool_allocator.build_test_nat_log(now_ns);
            return (vec![(rule.pool_name.clone(), ev)], 1, 0);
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

    fn run_nat_audit_pass(&self) -> NatAuditPassSummary {
        let mut seen = HashSet::new();
        let mut pools_audited = 0u32;
        let mut active_sessions = 0u64;
        let mut allocated_ports = 0u64;
        let mut active_pba_blocks = 0u64;
        let mut quarantined_blocks = 0u64;
        let mut pcp_pins = 0u64;
        let mut violations = Vec::new();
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
            violations.extend(summary.violations);
        }
        NatAuditPassSummary {
            pools_audited,
            active_sessions,
            allocated_ports,
            active_pba_blocks,
            quarantined_blocks,
            pcp_pins,
            violations,
        }
    }

    /// Live two-pass NAT consistency audit (`show security nat consistency`, #19581).
    pub(crate) fn audit_nat_consistency(&self) -> NatConsistencyReportWire {
        let pass1 = self.run_nat_audit_pass();
        let pass2 = self.run_nat_audit_pass();
        reconcile_nat_audit_passes(pass1.violations, pass2)
    }
}

#[cfg(test)]
#[path = "cgnat_tests.rs"]
mod tests;
