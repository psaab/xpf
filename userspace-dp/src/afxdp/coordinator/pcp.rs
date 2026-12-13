//! Coordinator dispatch for RFC 6887 PCP dataplane mapping pinning,
//! unpinning, and HA lease export/import (#19582).

use super::super::monotonic_nanos;
use super::Coordinator;
use crate::nat::{
    PcpPinError, PcpPinGrant, PcpPinRequest, PcpSyncRecord, PersistentSourceKey, SourceNatRule,
    TranslatedTuple,
};
use std::collections::HashSet;
use std::net::IpAddr;

fn rule_pool_ips(rule: &SourceNatRule) -> Vec<IpAddr> {
    let mut ips = Vec::with_capacity(rule.pool_addresses_v4.len() + rule.pool_addresses_v6.len());
    ips.extend(rule.pool_addresses_v4.iter().copied().map(IpAddr::V4));
    ips.extend(rule.pool_addresses_v6.iter().copied().map(IpAddr::V6));
    ips
}

fn is_pcp_eligible_pool_rule(r: &SourceNatRule) -> bool {
    r.pool_mode
        && r.pool_failure.is_none()
        && !r.off
        && !r.lenient_match_dropped
        && !r.no_translation
        && r.deterministic_v4.is_none()
}

impl Coordinator {
    fn find_pcp_pool_rule(&self, pool_name: &str) -> Option<&SourceNatRule> {
        if !pool_name.is_empty() {
            return self
                .forwarding
                .source_nat_rules
                .iter()
                .find(|r| is_pcp_eligible_pool_rule(r) && r.pool_name == pool_name);
        }
        self.forwarding
            .source_nat_rules
            .iter()
            .find(|r| is_pcp_eligible_pool_rule(r))
    }

    pub(crate) fn pcp_pin(
        &self,
        pool_name: &str,
        req: &PcpPinRequest,
    ) -> Result<(String, PcpPinGrant), PcpPinError> {
        let Some(rule) = self.find_pcp_pool_rule(pool_name) else {
            return Err(PcpPinError::NoResources);
        };
        let ips = rule_pool_ips(rule);
        let allowed_to_zone = (!rule.to_zone.is_empty()).then(|| rule.to_zone.clone());
        let excluded = |ip: IpAddr, port: u16| {
            rule.pcp_candidate_excluded(
                req.protocol,
                req.internal_ip,
                req.internal_port,
                req.routing_scope,
                TranslatedTuple { ip, port },
            )
        };
        let grant = rule.pool_allocator.pin_pcp_mapping_scoped(
            &ips,
            req,
            monotonic_nanos(),
            None,
            allowed_to_zone,
            Some(&excluded),
        )?;
        Ok((rule.pool_name.clone(), grant))
    }

    pub(crate) fn pcp_unpin(
        &self,
        pool_name: &str,
        key: PersistentSourceKey,
        nonce: Option<[u8; 12]>,
    ) -> bool {
        let now_ns = monotonic_nanos();
        if !pool_name.is_empty() {
            if let Some(rule) = self.find_pcp_pool_rule(pool_name) {
                return rule.pool_allocator.unpin_pcp_mapping(key, nonce, now_ns);
            }
        }
        // When pool_name is empty or the named pool rotated out, scan every
        // distinct pool allocator (deduplicated by shared allocator identity).
        let mut seen = HashSet::new();
        for rule in &self.forwarding.source_nat_rules {
            if !rule.pool_mode || !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                continue;
            }
            if rule.pool_allocator.unpin_pcp_mapping(key, nonce, now_ns) {
                return true;
            }
        }
        false
    }

    pub(crate) fn export_pcp_leases(&self) -> Vec<(String, PcpSyncRecord)> {
        let now_ns = monotonic_nanos();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for rule in &self.forwarding.source_nat_rules {
            if !is_pcp_eligible_pool_rule(rule) {
                continue;
            }
            if !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                continue;
            }
            for rec in rule.pool_allocator.export_pcp_leases(now_ns) {
                out.push((rule.pool_name.clone(), rec));
            }
        }
        out
    }

    pub(crate) fn import_pcp_leases(&self, records: &[(String, PcpSyncRecord)]) -> u64 {
        let now_ns = monotonic_nanos();
        let mut imported = 0u64;
        for (pool_name, rec) in records {
            let Some(rule) = self.find_pcp_pool_rule(pool_name) else {
                continue;
            };
            let ips = rule_pool_ips(rule);
            let allowed_to_zone = (!rule.to_zone.is_empty()).then(|| rule.to_zone.clone());
            let excluded = |ip: IpAddr, port: u16| {
                rule.pcp_candidate_excluded(
                    rec.protocol,
                    rec.internal_ip,
                    rec.internal_port,
                    rec.routing_scope,
                    TranslatedTuple { ip, port },
                )
            };
            if rule
                .pool_allocator
                .import_pcp_lease_scoped(
                    &ips,
                    rec,
                    now_ns,
                    None,
                    allowed_to_zone,
                    Some(&excluded),
                )
                .is_ok()
            {
                imported += 1;
            }
        }
        imported
    }
}
