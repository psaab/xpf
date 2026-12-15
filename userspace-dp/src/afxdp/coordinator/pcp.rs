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
    fn find_pcp_pool_rule(&self, pool_name: &str, rule_name: &str) -> Option<&SourceNatRule> {
        if !rule_name.is_empty() {
            return self.forwarding.source_nat_rules.iter().find(|r| {
                is_pcp_eligible_pool_rule(r)
                    && r.matches_pcp_rule_selector(rule_name)
                    && (pool_name.is_empty() || r.pool_name == pool_name)
            });
        }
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
        rule_name: &str,
        req: &PcpPinRequest,
    ) -> Result<(String, PcpPinGrant), PcpPinError> {
        let Some(rule) = self.find_pcp_pool_rule(pool_name, rule_name) else {
            return Err(PcpPinError::NoResources);
        };
        let ips = rule_pool_ips(rule);
        let allowed_to_zone = (!rule.to_zone.is_empty()).then(|| rule.to_zone.clone());
        let selector = rule.pcp_rule_selector();
        let allowed_rule = (!selector.is_empty()).then_some(selector);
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
            allowed_rule,
            Some(&excluded),
        )?;
        Ok((rule.pool_name.clone(), grant))
    }

    pub(crate) fn pcp_unpin(
        &self,
        pool_name: &str,
        key: PersistentSourceKey,
        nonce: Option<[u8; 12]>,
        expected_incarnation: Option<u64>,
    ) -> bool {
        let now_ns = monotonic_nanos();
        if !pool_name.is_empty() {
            if let Some(rule) = self.find_pcp_pool_rule(pool_name, "") {
                return rule.pool_allocator.unpin_pcp_mapping(
                    key,
                    nonce,
                    expected_incarnation,
                    now_ns,
                );
            }
        }
        // When pool_name is empty or the named pool rotated out, scan every
        // distinct pool allocator (deduplicated by shared allocator identity).
        let mut seen = HashSet::new();
        for rule in &self.forwarding.source_nat_rules {
            if !rule.pool_mode || !seen.insert(rule.pool_allocator.debug_shared_identity()) {
                continue;
            }
            if rule
                .pool_allocator
                .unpin_pcp_mapping(key, nonce, expected_incarnation, now_ns)
            {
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
            let Some(rule) = self.find_pcp_pool_rule(pool_name, &rec.rule_name) else {
                continue;
            };
            let ips = rule_pool_ips(rule);
            let allowed_to_zone = (!rule.to_zone.is_empty()).then(|| rule.to_zone.clone());
            let selector = rule.pcp_rule_selector();
            let allowed_rule = (!selector.is_empty()).then_some(selector);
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
                    allowed_rule,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::{NatScopeCtx, PersistentInbound, SourceNatRule, parse_source_nat_rules};
    use crate::protocol::SourceNATRuleSnapshot;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_shared_pool_snaps(reversed: bool) -> Vec<SourceNATRuleSnapshot> {
        let r1 = SourceNATRuleSnapshot {
            rule_set: "rs-wan1".into(),
            name: "r-wan1".into(),
            from_zone: "trust1".into(),
            to_zone: "wan1".into(),
            source_addresses: vec!["100.64.1.0/24".into()],
            pool_name: "shared-pool".into(),
            pool_addresses: vec!["203.0.113.10/32".into()],
            port_low: 40000,
            port_high: 40050,
            ..Default::default()
        };
        let r2 = SourceNATRuleSnapshot {
            rule_set: "rs-wan2".into(),
            name: "r-wan2".into(),
            from_zone: "trust2".into(),
            to_zone: "wan2".into(),
            source_addresses: vec!["100.64.2.0/24".into()],
            pool_name: "shared-pool".into(),
            pool_addresses: vec!["203.0.113.10/32".into()],
            port_low: 40000,
            port_high: 40050,
            ..Default::default()
        };
        if reversed { vec![r2, r1] } else { vec![r1, r2] }
    }

    #[test]
    fn shared_pcp_pool_binds_each_grant_to_originating_rule_and_zone_both_orders_19734() {
        for reversed in [false, true] {
            let mut coord = Coordinator::new();
            let snaps = make_shared_pool_snaps(reversed);
            coord.forwarding.source_nat_rules = parse_source_nat_rules(&snaps);
            assert_eq!(coord.forwarding.source_nat_rules.len(), 2);

            let sub2 = IpAddr::V4(Ipv4Addr::new(100, 64, 2, 20));
            let req2 = PcpPinRequest {
                protocol: 17,
                internal_ip: sub2,
                internal_port: 5060,
                routing_scope: 0,
                remote: None,
                suggested_ip: None,
                suggested_port: 0,
                prefer_failure: false,
                lifetime_ns: 300_000_000_000,
                nonce: [0x22; 12],
                opcode: 1,
                filters: Vec::new(),
            };
            let (pool, grant2) = coord
                .pcp_pin("shared-pool", "rs-wan2/r-wan2", &req2)
                .expect("pin via second rule on shared pool");
            assert_eq!(pool, "shared-pool");

            let now_ns = monotonic_nanos();
            let remote = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
            let find_rule = |sel: &str| -> &SourceNatRule {
                coord
                    .forwarding
                    .source_nat_rules
                    .iter()
                    .find(|r| r.matches_pcp_rule_selector(sel))
                    .unwrap()
            };
            let rule1 = find_rule("rs-wan1/r-wan1");
            let rule2 = find_rule("rs-wan2/r-wan2");

            // Inbound via wan2 (originating rule's outside zone) MUST be admitted.
            assert!(
                matches!(
                    rule2.pool_allocator.persistent_inbound_lookup_for_rule(
                        17,
                        grant2.translated_ip,
                        grant2.translated_port,
                        remote,
                        12345,
                        now_ns,
                        rule2,
                        "wan2",
                        &rule2.from_zone,
                        "wan2",
                        &NatScopeCtx::default(),
                    ),
                    PersistentInbound::Permitted {
                        internal_port: 5060,
                        ..
                    }
                ),
                "reversed={reversed}: wan2 inbound must succeed"
            );
            // Inbound via wan1 (sibling rule's outside zone) MUST be rejected.
            assert_eq!(
                rule1.pool_allocator.persistent_inbound_lookup_for_rule(
                    17,
                    grant2.translated_ip,
                    grant2.translated_port,
                    remote,
                    12345,
                    now_ns,
                    rule1,
                    "wan1",
                    &rule1.from_zone,
                    "wan1",
                    &NatScopeCtx::default(),
                ),
                PersistentInbound::Miss,
                "reversed={reversed}: wan1 inbound must not match rs-wan2 pin"
            );

            // Export + standby import MUST preserve rule_name and zone scoping!
            let exported = coord.export_pcp_leases();
            assert_eq!(exported.len(), 1);
            assert_eq!(exported[0].1.rule_name, "rs-wan2/r-wan2");

            let mut standby = Coordinator::new();
            standby.forwarding.source_nat_rules = parse_source_nat_rules(&snaps);
            assert_eq!(standby.import_pcp_leases(&exported), 1);
            let s_rule2 = standby
                .forwarding
                .source_nat_rules
                .iter()
                .find(|r| r.matches_pcp_rule_selector("rs-wan2/r-wan2"))
                .unwrap();
            assert!(matches!(
                s_rule2.pool_allocator.persistent_inbound_lookup_for_rule(
                    17,
                    grant2.translated_ip,
                    grant2.translated_port,
                    remote,
                    12345,
                    monotonic_nanos(),
                    s_rule2,
                    "wan2",
                    &s_rule2.from_zone,
                    "wan2",
                    &NatScopeCtx::default(),
                ),
                PersistentInbound::Permitted {
                    internal_port: 5060,
                    ..
                }
            ));
        }

        // Unknown explicit rule selector MUST fail closed instead of falling back to rule 1.
        let mut coord = Coordinator::new();
        coord.forwarding.source_nat_rules = parse_source_nat_rules(&make_shared_pool_snaps(false));
        let err = coord
            .pcp_pin(
                "shared-pool",
                "rs-missing/r-missing",
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 2, 20)),
                    internal_port: 5060,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: None,
                    suggested_port: 0,
                    prefer_failure: false,
                    lifetime_ns: 300_000_000_000,
                    nonce: [0x33; 12],
                    opcode: 1,
                    filters: Vec::new(),
                },
            )
            .unwrap_err();
        assert_eq!(err, PcpPinError::NoResources);

        // Fail-open guard: even if rule 1 is source-unconstrained (`any`),
        // a grant from rule 2 MUST NOT admit inbound on rule 1's zone.
        let mut snaps = make_shared_pool_snaps(false);
        snaps[0].source_addresses.clear();
        let mut coord = Coordinator::new();
        coord.forwarding.source_nat_rules = parse_source_nat_rules(&snaps);
        let (_, grant2) = coord
            .pcp_pin(
                "shared-pool",
                "rs-wan2/r-wan2",
                &PcpPinRequest {
                    protocol: 17,
                    internal_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 2, 25)),
                    internal_port: 5061,
                    routing_scope: 0,
                    remote: None,
                    suggested_ip: None,
                    suggested_port: 0,
                    prefer_failure: false,
                    lifetime_ns: 300_000_000_000,
                    nonce: [0x44; 12],
                    opcode: 1,
                    filters: Vec::new(),
                },
            )
            .expect("pin via rule2 with unconstrained rule1");
        let rule1 = &coord.forwarding.source_nat_rules[0];
        assert_eq!(
            rule1.pool_allocator.persistent_inbound_lookup_for_rule(
                17,
                grant2.translated_ip,
                grant2.translated_port,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                12345,
                monotonic_nanos(),
                rule1,
                "wan1",
                &rule1.from_zone,
                "wan1",
                &NatScopeCtx::default(),
            ),
            PersistentInbound::Miss,
            "unconstrained rule1 must not hijack rule2's grant on wan1"
        );
    }
}
