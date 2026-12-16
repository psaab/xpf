//! CGNAT automatic hairpinning (RFC 4787 REQ-9/12) and cross-VRF source-NAT
//! pool routing helpers for `poll_descriptor` (#19581).
//!
//! # Security & Performance Invariants
//! - Automatic hairpinning runs inside the standard pre-routing DNAT tier AFTER
//!   static DNAT, persistent/PCP DNAT, and dynamic DNAT pools, so every security
//!   check downstream (input ACLs/filters, screen/IDS, zone security policy, VRF
//!   routing, and HA active/standby RG enforcement) runs unmodified against the
//!   hairpinned destination.
//! - Hairpinning is strictly gated on the source-NAT rule's **subscriber-side**
//!   ingress scope (`from_zone`, `from_interface`, `from_routing_instance`,
//!   `source_v4/v6`) and `routing_domain` so unsolicited WAN/untrust or third-VRF
//!   packets can NEVER hit `PreroutingDnatVerdict::Hairpin` (C1).
//! - Live reverse lookups hit the O(1) 64-shard `HairpinReverseIndex` and O(1)
//!   `persistent_by_translated` map — ZERO full-table or 16-shard scans (C1).
//! - Cross-VRF pool routing returns a pre-computed `&str` table name (ZERO
//!   per-flow `format!` String allocation) and evaluates source-NAT rules in
//!   strict order so earlier `off` or non-VRF rules shadow later cross-VRF rules (M2).

use super::*;
use crate::nat::{NatDecision, SourceNatFlowKey, match_source_nat_for_single_rule};

/// Resolve an automatic RFC 4787 REQ-9/12 hairpin destination when `dst_ip`
/// belongs to an active SNAT/EIM/PBA pool, the packet arrived on that rule's
/// **subscriber-side** ingress scope, and `(protocol, dst_ip, lookup_port)`
/// matches a live external mapping in `routing_domain`.
///
/// Enforces the self-hairpin guard (`internal_ip != src_ip`) so a subscriber
/// contacting its own external mapping is never bounced back to itself.
/// For ICMP/ICMPv6 Echo, uses `src_port` (Echo ID) as the lookup port and
/// leaves `rewrite_dst_port = None` (M1).
#[allow(clippy::too_many_arguments)]
#[inline]
pub(in crate::afxdp) fn lookup_automatic_hairpin(
    forwarding: &ForwardingState,
    protocol: u8,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    src_ip: IpAddr,
    routing_domain: u32,
    scope: &PreroutingIngressScope<'_>,
    now_ns: u64,
) -> Option<(NatDecision, usize)> {
    let is_icmp = matches!(protocol, PROTO_ICMP | PROTO_ICMPV6);
    let lookup_port = if is_icmp { src_port } else { dst_port };
    for (idx, rule) in forwarding.source_nat_rules.iter().enumerate() {
        if !rule.pool_mode
            || rule.off
            || rule.lenient_match_dropped
            || rule.pool_failure.is_some()
        {
            continue;
        }
        if !rule.pool_contains_address(dst_ip) {
            continue;
        }
        // C1: Strictly require subscriber-side ingress match — reject WAN/untrust
        // and third-VRF arrivals before touching the reverse index.
        if !rule.matches_hairpin_subscriber_ingress(
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
            src_ip,
        ) {
            continue;
        }
        if let Some((internal_ip, internal_port)) = rule.pool_allocator.lookup_hairpin_target(
            protocol,
            dst_ip,
            lookup_port,
            src_ip,
            src_port,
            routing_domain,
            now_ns,
        ) {
            // Self-hairpin guard: never bounce a subscriber back to itself.
            if internal_ip == src_ip {
                continue;
            }
            let decision = NatDecision {
                rewrite_dst: Some(internal_ip),
                rewrite_dst_port: (!rule.no_translation && !is_icmp).then_some(internal_port),
                ..NatDecision::default()
            };
            return Some((decision, idx));
        }
    }
    None
}

/// Complete the RFC 4787 REQ-9 4-way hairpin rewrite after zone/policy
/// admission by allocating an outbound SNAT translation from the hairpinned
/// pool whenever no explicit SNAT rule already rewrote the source address.
#[allow(clippy::too_many_arguments)]
pub(in crate::afxdp) fn compose_hairpin_source_nat(
    forwarding: &ForwardingState,
    hairpin_rule_idx: usize,
    mut decision: SessionDecision,
    nat_match_flow: &SessionFlow,
    now_ns: u64,
    worker_id: u32,
) -> Result<
    (
        SessionDecision,
        Option<SessionKey>,
        Option<Arc<crate::nat::NatRuleCounter>>,
    ),
    crate::nat::SourceNatFailure,
> {
    let Some(rule) = forwarding.source_nat_rules.get(hairpin_rule_idx) else {
        return Ok((decision, None, None));
    };
    if decision.nat.rewrite_src.is_some() {
        rule.pool_allocator.record_hairpin_hit();
        return Ok((decision, None, None));
    }
    let snat_flow = SourceNatFlowKey {
        protocol: nat_match_flow.forward_key.protocol,
        src_ip: nat_match_flow.forward_key.src_ip,
        dst_ip: nat_match_flow.forward_key.dst_ip,
        src_port: nat_match_flow.forward_key.src_port,
        dst_port: nat_match_flow.forward_key.dst_port,
        // M1: carry the real routing_domain instead of hardcoded 0.
        routing_scope: nat_match_flow.forward_key.routing_domain,
    };
    let mut hp_counter = None;
    let snat_decision = match_source_nat_for_single_rule(
        &forwarding.iface_nat_allocators,
        rule,
        snat_flow,
        now_ns,
        worker_id,
        &mut hp_counter,
    )?;
    decision.nat = decision.nat.merge(snat_decision);
    rule.pool_allocator.record_hairpin_hit();
    Ok((decision, Some(nat_match_flow.forward_key.clone()), hp_counter))
}

/// Apply RFC 4787 hairpin SNAT composition when `hairpin_pool_rule_idx` is set.
/// Stamps `source_nat_static = Some(false)` when hairpin SNAT allocates the
/// dynamic pool rewrite so stale-session revalidation preserves provenance (#20072).
#[allow(clippy::too_many_arguments)]
pub(in crate::afxdp) fn apply_hairpin_source_nat_if_needed(
    forwarding: &ForwardingState,
    hairpin_pool_rule_idx: Option<usize>,
    decision: &mut SessionDecision,
    source_nat_release_key: &mut Option<SessionKey>,
    source_nat_counter: &mut Option<Arc<crate::nat::NatRuleCounter>>,
    source_nat_static: &mut Option<bool>,
    nat_match_flow: &SessionFlow,
    now_ns: u64,
    worker_id: u32,
) -> Result<(), crate::nat::SourceNatFailure> {
    let Some(hp_idx) = hairpin_pool_rule_idx else {
        return Ok(());
    };
    let had_src_rewrite = decision.nat.rewrite_src.is_some();
    let (hp_dec, hp_rel, hp_counter) = compose_hairpin_source_nat(
        forwarding,
        hp_idx,
        *decision,
        nat_match_flow,
        now_ns,
        worker_id,
    )?;
    *decision = hp_dec;
    if !had_src_rewrite && decision.nat.rewrite_src.is_some() && source_nat_static.is_none() {
        *source_nat_static = Some(false);
    }
    if hp_rel.is_some() && source_nat_release_key.is_none() {
        *source_nat_release_key = hp_rel;
    }
    if hp_counter.is_some() && source_nat_counter.is_none() {
        *source_nat_counter = hp_counter;
    }
    Ok(())
}

/// #20072: revalidate automatic RFC 4787 hairpin source NAT against the live
/// pool rule `hp_idx` during stale-session revalidation.
#[allow(clippy::too_many_arguments)]
pub(super) fn revalidate_hairpin_source_nat(
    forwarding: &ForwardingState,
    hp_idx: usize,
    scope: &crate::nat::NatScopeCtx<'_>,
    from_zone: &str,
    to_zone: &str,
    forward_key: &SessionKey,
    source_nat_dst: IpAddr,
    source_nat_dport: u16,
    nat: crate::nat::NatDecision,
    translated_src: IpAddr,
    effective_mode: crate::nat::RevalidationReserveMode,
    now_ns: u64,
) -> crate::nat::SourceNatRevalidationOutcome {
    let Some(hp_rule) = forwarding.source_nat_rules.get(hp_idx) else {
        return crate::nat::SourceNatRevalidationOutcome::GeometryMismatch;
    };
    crate::nat::revalidate_and_reserve_hairpin_source_nat_rule(
        &forwarding.iface_nat_allocators,
        hp_rule,
        scope,
        from_zone,
        to_zone,
        forward_key.src_ip,
        source_nat_dst,
        forward_key.protocol,
        forward_key.src_port,
        source_nat_dport,
        forward_key.routing_domain,
        nat.source_nat_icmp,
        translated_src,
        nat.rewrite_src_port,
        effective_mode,
        now_ns,
    )
}

/// #14315/#20072: tri-state outcome for read-only persistent-NAT / PCP
/// destination revalidation, mirroring `prerouting_dnat.rs` so `Denied` fails
/// closed without falling through to dynamic DNAT or `lookup_automatic_hairpin`,
/// and subscriber-side persistent-NAT/PCP hairpin carries its owning pool index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PersistentNatRevalOutcome {
    Miss,
    Denied,
    Permitted(NatDecision, Option<usize>),
}

#[allow(clippy::too_many_arguments)]
pub(super) fn persistent_nat_destination_for_revalidation(
    forwarding: &ForwardingState,
    forward_key: &SessionKey,
    now_ns: u64,
    ingress_zone: &str,
    ingress_ifname: &str,
    ingress_routing_instance: &str,
    internal_zone: &str,
    scope_ambiguous: bool,
) -> PersistentNatRevalOutcome {
    let mut persistent_dnat: Option<NatDecision> = None;
    let mut matched_rule_idx: Option<usize> = None;
    let mut denied = false;
    for (rule_idx, rule) in forwarding.source_nat_rules.iter().enumerate() {
        if !rule.pool_mode || (!rule.persistent_nat && !rule.pool_allocator.has_pcp_pins()) {
            continue;
        }
        let pool_contains_target = match forward_key.dst_ip {
            IpAddr::V4(ip) => rule.pool_index_v4.contains_key(&ip),
            IpAddr::V6(ip) => rule.pool_index_v6.contains_key(&ip),
        };
        if !pool_contains_target {
            continue;
        }
        let arrival_scope = crate::nat::NatScopeCtx {
            ingress_ifname,
            ingress_routing_instance,
            ..crate::nat::NatScopeCtx::default()
        };
        let packet_from_zone: &str = if !internal_zone.is_empty() {
            internal_zone
        } else if rule.from_zone.is_empty() {
            ingress_zone
        } else {
            &rule.from_zone
        };
        match rule.pool_allocator.persistent_inbound_lookup_for_rule(
            forward_key.protocol,
            forward_key.dst_ip,
            forward_key.dst_port,
            forward_key.src_ip,
            forward_key.src_port,
            now_ns,
            rule,
            ingress_zone,
            packet_from_zone,
            ingress_zone,
            &arrival_scope,
        ) {
            crate::nat::PersistentInbound::Miss => {}
            crate::nat::PersistentInbound::Denied => {
                denied = true;
            }
            crate::nat::PersistentInbound::Permitted {
                internal_ip,
                internal_port,
                address_only,
                lease_key: _,
            } => {
                let candidate = NatDecision {
                    rewrite_dst: Some(internal_ip),
                    rewrite_dst_port: (!address_only).then_some(internal_port),
                    ..NatDecision::default()
                };
                if persistent_dnat.is_some_and(|previous| previous != candidate) {
                    return PersistentNatRevalOutcome::Denied;
                }
                if persistent_dnat.is_none() {
                    matched_rule_idx = Some(rule_idx);
                }
                persistent_dnat = Some(candidate);
            }
        }
    }
    if denied {
        return PersistentNatRevalOutcome::Denied;
    }
    let Some(decision) = persistent_dnat else {
        return PersistentNatRevalOutcome::Miss;
    };
    let hairpin_idx = if !scope_ambiguous
        && let Some(r_idx) = matched_rule_idx
        && let Some(rule) = forwarding.source_nat_rules.get(r_idx)
        && decision.rewrite_dst != Some(forward_key.src_ip)
        && rule.matches_hairpin_subscriber_ingress(
            ingress_zone,
            ingress_ifname,
            ingress_routing_instance,
            forward_key.src_ip,
        )
    {
        Some(r_idx)
    } else {
        None
    };
    PersistentNatRevalOutcome::Permitted(decision, hairpin_idx)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativeTable<'a> {
    Default,
    Named(&'a str),
    /// Non-default routing-instance with no route table for this address family:
    /// MUST treat as `NoRoute` and NEVER fall back to global `inet.0`/`inet6.0` (#19991).
    Absent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EgressScopeLookup<'a> {
    Resolved(&'a str, &'a str, &'a str, &'a str),
    /// Matched a terminal/non-forwarding route (`DiscardRoute`, `RejectRoute`,
    /// `LocalDelivery`, etc.): MUST NOT fall through to a cross-VRF pool VRF (#19991).
    TerminalOrNonForwarding,
    /// Genuine `ForwardingDisposition::NoRoute` (eligible for isolated-VRF pool fallback).
    NoRoute,
}

/// Resolve `(egress_zone, egress_ifname, egress_config_ifname, egress_ri)` by
/// probing `target_ip` in `table` (zero heap allocation, read-only FIB lookup).
fn resolve_egress_scope_in_table<'a>(
    forwarding: &'a ForwardingState,
    flow: &SessionFlow,
    target_ip: IpAddr,
    table: Option<&str>,
) -> EgressScopeLookup<'a> {
    let res = lookup_forwarding_resolution_inner_ecmp(
        forwarding,
        None,
        target_ip,
        table,
        Some(ecmp_hash_flow(&flow.forward_key)),
    )
    .resolution;
    if res.egress_ifindex <= 0 {
        return if res.disposition == ForwardingDisposition::NoRoute {
            EgressScopeLookup::NoRoute
        } else {
            EgressScopeLookup::TerminalOrNonForwarding
        };
    }
    let egress_zone = forwarding
        .zone_id_to_name
        .get(&forwarding.egress_zone_id(res.egress_ifindex))
        .map(String::as_str)
        .unwrap_or("");
    let egress_ifname = forwarding
        .ifindex_to_name
        .get(&res.egress_ifindex)
        .map(String::as_str)
        .unwrap_or("");
    let egress_cfg_ifname = forwarding
        .ifindex_to_config_name
        .get(&res.egress_ifindex)
        .map(String::as_str)
        .unwrap_or("");
    let egress_ri = forwarding
        .ifindex_to_routing_instance
        .get(&res.egress_ifindex)
        .map(String::as_str)
        .unwrap_or("");
    EgressScopeLookup::Resolved(egress_zone, egress_ifname, egress_cfg_ifname, egress_ri)
}

/// Resolve the packet's native FIB table name without heap allocation (#19991).
/// Distinguishes default VRF (`NativeTable::Default`) from an empty/single-stack
/// non-default VRF (`NativeTable::Absent`) so an isolated VRF never probes
/// global `inet.0`/`inet6.0`.
fn native_table_for_ingress<'a>(
    forwarding: &'a ForwardingState,
    flow: &SessionFlow,
    ingress_ri: &str,
    target_ip: IpAddr,
) -> NativeTable<'a> {
    if flow.forward_key.routing_domain != 0 {
        if let Some(tables) = forwarding
            .install_tables
            .get(&flow.forward_key.routing_domain)
        {
            return match target_ip {
                IpAddr::V4(_) => tables.v4.as_deref().map_or(NativeTable::Absent, NativeTable::Named),
                IpAddr::V6(_) => tables.v6.as_deref().map_or(NativeTable::Absent, NativeTable::Named),
            };
        }
        if ingress_ri.is_empty()
            || ingress_ri == "default"
            || ingress_ri == "main"
            || ingress_ri == crate::nat::NAT_DEFAULT_ROUTING_INSTANCE_WIRE
        {
            return NativeTable::Absent;
        }
    } else if ingress_ri.is_empty()
        || ingress_ri == "default"
        || ingress_ri == "main"
        || ingress_ri == crate::nat::NAT_DEFAULT_ROUTING_INSTANCE_WIRE
    {
        return NativeTable::Default;
    }
    let suffix = match target_ip {
        IpAddr::V4(_) => ".inet.0",
        IpAddr::V6(_) => ".inet6.0",
    };
    let matches_ri = |name: &&String| {
        name.len() == ingress_ri.len() + suffix.len()
            && name.starts_with(ingress_ri)
            && name.ends_with(suffix)
    };
    forwarding
        .route_table_identities
        .keys()
        .find(matches_ri)
        .or_else(|| match target_ip {
            IpAddr::V4(_) => forwarding.routes_v4.keys().find(matches_ri),
            IpAddr::V6(_) => forwarding.routes_v6.keys().find(matches_ri),
        })
        .map(String::as_str)
        .map_or(NativeTable::Absent, NativeTable::Named)
}

/// Resolve a cross-VRF FIB table override when the **first matching**
/// source-NAT rule configures a pool translation-target `routing-instance <vrf>`
/// (#19581 M2 / #19991).
///
/// Evaluates source-NAT rules in strict config order while honoring each rule's
/// authored `to_zone`/`to_interface`/`to_routing_instance` scope:
/// - If a rule constrains its `to`-scope and the native FIB resolves `target_ip`
///   to an egress that does NOT satisfy that `to`-scope (or hits a terminal
///   `DiscardRoute`/`RejectRoute`), the rule does not apply (neither hijacking
///   internal/other-zone/discarded traffic into a pool VRF nor shadowing a later
///   rule whose `to`-scope matches).
/// - If the native FIB has no route (`NoRoute` — including an empty/single-stack
///   non-default VRF whose table is absent), a cross-VRF rule applies only if
///   resolving in its pool VRF lands on an egress that satisfies the rule's
///   `to`-scope.
/// Zero heap allocation.
#[inline]
fn pool_table_install_stamp(
    _forwarding: &ForwardingState,
    pool_routing_instance: &str,
    _pool_table: &str,
) -> (u32, u32) {
    if pool_routing_instance.is_empty()
        || pool_routing_instance == "default"
        || pool_routing_instance == "main"
        || pool_routing_instance == crate::nat::NAT_DEFAULT_ROUTING_INSTANCE_WIRE
    {
        return (0, 0);
    }
    crate::session::install_table_identity(pool_routing_instance)
}

/// #20070/#20071: resolve cross-VRF pool FIB table override AND its install-table
/// `(domain, check)` stamp so re-resolution preserves the pool routing-instance
/// table across forwarding-generation bumps and HA refreshes. Zero heap allocation.
pub(in crate::afxdp) fn cross_vrf_pool_table_override_with_stamp<'a>(
    forwarding: &'a ForwardingState,
    flow: &SessionFlow,
    ingress_zone: &str,
    ingress_ifname: &str,
    ingress_ri: &str,
    target_ip: IpAddr,
) -> Option<(&'a str, (u32, u32))> {
    if !forwarding
        .source_nat_rules
        .iter()
        .any(|r| !r.lenient_match_dropped && r.pool_routing_table_for(target_ip).is_some())
    {
        return None;
    }
    let mut native_egress: Option<EgressScopeLookup<'a>> = None;
    for rule in &forwarding.source_nat_rules {
        if rule.lenient_match_dropped {
            continue;
        }
        if !rule.matches_cross_vrf_ingress_and_tuple(
            ingress_zone,
            ingress_ifname,
            ingress_ri,
            flow.forward_key.src_ip,
            target_ip,
            flow.forward_key.protocol,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
        ) {
            continue;
        }
        if !rule.has_to_scope() {
            // Unconstrained `to`-scope: first matching rule is authoritative.
            if rule.off || !rule.pool_mode || rule.pool_failure.is_some() {
                return None;
            }
            return rule.pool_routing_table_for(target_ip).map(|tbl| {
                (
                    tbl,
                    pool_table_install_stamp(forwarding, &rule.pool_routing_instance, tbl),
                )
            });
        }
        let native = *native_egress.get_or_insert_with(|| {
            match native_table_for_ingress(forwarding, flow, ingress_ri, target_ip) {
                NativeTable::Default => {
                    resolve_egress_scope_in_table(forwarding, flow, target_ip, None)
                }
                NativeTable::Named(tbl) => {
                    resolve_egress_scope_in_table(forwarding, flow, target_ip, Some(tbl))
                }
                NativeTable::Absent => EgressScopeLookup::NoRoute,
            }
        });
        match native {
            EgressScopeLookup::Resolved(tz, tif, tcfg, tri) => {
                if !rule.matches_to_scope(tz, tif, tcfg, tri) {
                    continue;
                }
                if rule.off || !rule.pool_mode || rule.pool_failure.is_some() {
                    return None;
                }
                return rule.pool_routing_table_for(target_ip).map(|tbl| {
                    (
                        tbl,
                        pool_table_install_stamp(forwarding, &rule.pool_routing_instance, tbl),
                    )
                });
            }
            EgressScopeLookup::TerminalOrNonForwarding => {
                // Native FIB matched a terminal Discard/Reject/Local route:
                // never fall through to the isolated-VRF pool-table probe.
                continue;
            }
            EgressScopeLookup::NoRoute => {}
        }
        // Native table had no route (isolated subscriber VRF): only a cross-VRF
        // pool rule whose pool table resolves to an egress matching this rule's
        // `to`-scope can apply.
        if rule.off || !rule.pool_mode || rule.pool_failure.is_some() {
            continue;
        }
        let Some(pool_table) = rule.pool_routing_table_for(target_ip) else {
            continue;
        };
        if let EgressScopeLookup::Resolved(pz, pif, pcfg, pri) =
            resolve_egress_scope_in_table(forwarding, flow, target_ip, Some(pool_table))
        {
            if rule.matches_to_scope(pz, pif, pcfg, pri) {
                let stamp =
                    pool_table_install_stamp(forwarding, &rule.pool_routing_instance, pool_table);
                return Some((pool_table, stamp));
            }
        }
    }
    None
}

#[cfg(test)]
pub(in crate::afxdp) fn cross_vrf_pool_table_override<'a>(
    forwarding: &'a ForwardingState,
    flow: &SessionFlow,
    ingress_zone: &str,
    ingress_ifname: &str,
    ingress_ri: &str,
    target_ip: IpAddr,
) -> Option<&'a str> {
    cross_vrf_pool_table_override_with_stamp(
        forwarding,
        flow,
        ingress_zone,
        ingress_ifname,
        ingress_ri,
        target_ip,
    )
    .map(|(tbl, _)| tbl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SourceNATRuleSnapshot;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn test_pba_pool_forwarding() -> ForwardingState {
        let mut fw = ForwardingState::default();
        fw.source_nat_rules = crate::nat::parse_source_nat_rules(&[SourceNATRuleSnapshot {
            name: "cgnat-pba".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            from_routing_instance: "vrf-sub".to_string(),
            source_addresses: vec!["100.64.0.0/10".to_string()],
            pool_name: "pba-pool".to_string(),
            pool_addresses: vec!["203.0.113.0/30".to_string()],
            pool_exclude_addresses: vec![
                "203.0.113.0/32".to_string(),
                "203.0.113.3/32".to_string(),
            ],
            pool_routing_instance: "vrf-wan".to_string(),
            port_low: 10000,
            port_high: 10127,
            port_overloading_factor: 1,
            pba_block_size: 64,
            pba_max_blocks_per_host: 2,
            pba_active_block_timeout_secs: 0,
            pba_block_hold_down_secs: 120,
            ..Default::default()
        }]);
        fw
    }

    #[test]
    fn nat_hairpin_automatic_tcp_udp_icmp_and_self_guard_19581() {
        let fw = test_pba_pool_forwarding();
        let rule = &fw.source_nat_rules[0];
        // Pool exclude must have filtered .0 and .3, leaving .1 and .2.
        assert_eq!(rule.pool_addresses_v4.len(), 2);
        assert!(rule.pool_contains_address(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
        assert!(!rule.pool_contains_address(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0))));
        assert!(!rule.pool_contains_address(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3))));

        let trust_scope = PreroutingIngressScope {
            zone_name: "trust",
            ifname: "ge-0/0/1.0",
            routing_instance: "vrf-sub",
            ambiguous_provenance: false,
            logical_ifindex: 0,
        };
        let wan_scope = PreroutingIngressScope {
            zone_name: "untrust",
            ifname: "ge-0/0/0.0",
            routing_instance: "vrf-wan",
            ambiguous_provenance: false,
            logical_ifindex: 0,
        };
        let other_vrf_scope = PreroutingIngressScope {
            zone_name: "trust",
            ifname: "ge-0/0/2.0",
            routing_instance: "vrf-other",
            ambiguous_provenance: false,
            logical_ifindex: 0,
        };

        // Subscriber A allocates TCP, UDP, and ICMP Echo mappings in routing_domain=7.
        let sub_a = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10));
        let sub_b = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 20));
        let remote = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));

        for (proto, sport, dport, is_icmp) in [
            (PROTO_TCP, 40000u16, 443u16, false),
            (PROTO_UDP, 50000u16, 53u16, false),
            (PROTO_ICMP, 1234u16, 0u16, true),
        ] {
            let flow_a = SourceNatFlowKey {
                protocol: proto,
                src_ip: sub_a,
                dst_ip: remote,
                src_port: sport,
                dst_port: dport,
                routing_scope: 7,
            };
            let mut counter = None;
            let dec = match_source_nat_for_single_rule(
                &fw.iface_nat_allocators,
                rule,
                flow_a,
                1_000_000_000,
                0,
                &mut counter,
            )
            .expect("sub A alloc");
            let ext_ip = dec.rewrite_src.expect("ext ip");
            let ext_port = dec.rewrite_src_port.expect("ext port");

            let (hp_sport, hp_dport) = if is_icmp {
                (ext_port, 0)
            } else {
                (55555, ext_port)
            };

            // Legitimate subscriber B in matching trust/vrf-sub/domain=7 -> Hairpin!
            let hp = lookup_automatic_hairpin(
                &fw,
                proto,
                ext_ip,
                hp_sport,
                hp_dport,
                sub_b,
                7,
                &trust_scope,
                2_000_000_000,
            )
            .expect("subscriber B must hairpin");
            assert_eq!(hp.0.rewrite_dst, Some(sub_a));
            if is_icmp {
                assert_eq!(hp.0.rewrite_dst_port, None);
            } else {
                assert_eq!(hp.0.rewrite_dst_port, Some(sport));
            }
            assert_eq!(hp.1, 0);

            // C1 SECURITY: WAN/untrust arrival MUST be rejected (never unsolicited Hairpin!).
            assert!(
                lookup_automatic_hairpin(
                    &fw,
                    proto,
                    ext_ip,
                    hp_sport,
                    hp_dport,
                    remote,
                    7,
                    &wan_scope,
                    2_000_000_000,
                )
                .is_none(),
                "unsolicited WAN/untrust packet must NEVER hit automatic hairpin"
            );

            // C1 SECURITY: Third-VRF arrival MUST be rejected!
            assert!(
                lookup_automatic_hairpin(
                    &fw,
                    proto,
                    ext_ip,
                    hp_sport,
                    hp_dport,
                    sub_b,
                    7,
                    &other_vrf_scope,
                    2_000_000_000,
                )
                .is_none(),
                "third-VRF packet must NEVER hit automatic hairpin"
            );

            // C1 SECURITY: Mismatched routing_domain MUST be rejected!
            assert!(
                lookup_automatic_hairpin(
                    &fw,
                    proto,
                    ext_ip,
                    hp_sport,
                    hp_dport,
                    sub_b,
                    99,
                    &trust_scope,
                    2_000_000_000,
                )
                .is_none(),
                "cross-routing-domain packet must NEVER hit automatic hairpin"
            );

            // Self-hairpin guard: Subscriber A targeting its OWN external mapping -> None!
            assert!(
                lookup_automatic_hairpin(
                    &fw,
                    proto,
                    ext_ip,
                    hp_sport,
                    hp_dport,
                    sub_a,
                    7,
                    &trust_scope,
                    2_000_000_000,
                )
                .is_none(),
                "self-hairpin must be blocked"
            );
        }

        // R2-2: rule with empty `from_zone` and `to_zone = "untrust"` MUST still
        // reject WAN arrivals on `untrust`!
        let open_from = crate::nat::parse_source_nat_rules(&[SourceNATRuleSnapshot {
            name: "any-to-wan".to_string(),
            from_zone: String::new(),
            to_zone: "untrust".to_string(),
            pool_name: "pba-pool".to_string(),
            pool_addresses: vec!["203.0.113.1/32".to_string()],
            ..Default::default()
        }]);
        assert!(
            !open_from[0].matches_hairpin_subscriber_ingress("untrust", "ge-0/0/0.0", "", sub_b),
            "empty from_zone rule must still reject to_zone WAN ingress"
        );
        assert!(
            open_from[0].matches_hairpin_subscriber_ingress("trust", "ge-0/0/1.0", "", sub_b),
            "empty from_zone rule should permit non-to_zone subscriber ingress"
        );
    }

    #[test]
    fn nat_cross_vrf_pool_routing_instance_table_resolution_19581() {
        let mut fw = ForwardingState::default();
        // Rule 0: explicit `off` exemption for 100.64.0.99/32 MUST shadow Rule 1!
        // Rule 1: default-RI sentinel (`\x00xpf-default-routing-instance`) -> inet.0 / inet6.0.
        // Rule 2: named VRF `vrf-wan` -> vrf-wan.inet.0 / vrf-wan.inet6.0.
        fw.source_nat_rules = crate::nat::parse_source_nat_rules(&[
            SourceNATRuleSnapshot {
                name: "exempt-off".to_string(),
                from_zone: "trust".to_string(),
                source_addresses: vec!["100.64.0.99/32".to_string()],
                off: true,
                ..Default::default()
            },
            SourceNATRuleSnapshot {
                name: "default-ri-pool".to_string(),
                from_zone: "trust".to_string(),
                source_addresses: vec!["100.64.1.0/24".to_string()],
                pool_name: "p-default".to_string(),
                pool_addresses: vec!["203.0.113.10/32".to_string()],
                pool_routing_instance: crate::nat::NAT_DEFAULT_ROUTING_INSTANCE_WIRE.to_string(),
                port_low: 10000,
                port_high: 10063,
                ..Default::default()
            },
            SourceNATRuleSnapshot {
                name: "vrf-wan-pool".to_string(),
                from_zone: "trust".to_string(),
                from_routing_instance: "vrf-sub".to_string(),
                source_addresses: vec!["100.64.0.0/10".to_string()],
                pool_name: "p-wan".to_string(),
                pool_addresses: vec!["203.0.113.20/32".to_string()],
                pool_routing_instance: "vrf-wan".to_string(),
                port_low: 10000,
                port_high: 10063,
                ..Default::default()
            },
        ]);

        let make_flow = |src: IpAddr, dst: IpAddr| SessionFlow {
            src_ip: src,
            dst_ip: dst,
            forward_key: SessionKey {
                addr_family: if src.is_ipv4() {
                    libc::AF_INET as u8
                } else {
                    libc::AF_INET6 as u8
                },
                protocol: PROTO_TCP,
                src_ip: src,
                dst_ip: dst,
                src_port: 50000,
                dst_port: 443,
                routing_domain: 0,
                discriminator: Default::default(),
            },
        };

        // Rule 0 `off` shadows Rule 2 -> None!
        let f_off = make_flow(
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        );
        assert_eq!(
            cross_vrf_pool_table_override(
                &fw,
                &f_off,
                "trust",
                "ge-0/0/1.0",
                "vrf-sub",
                f_off.dst_ip,
            ),
            None
        );

        // Rule 1 default-RI sentinel -> inet.0!
        let f_def = make_flow(
            IpAddr::V4(Ipv4Addr::new(100, 64, 1, 5)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        );
        assert_eq!(
            cross_vrf_pool_table_override(&fw, &f_def, "trust", "ge-0/0/1.0", "", f_def.dst_ip),
            Some("inet.0")
        );

        // Rule 2 strict `from_routing_instance`: empty ingress_ri MUST NOT match `vrf-sub`!
        let f_vrf = make_flow(
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        );
        assert_eq!(
            cross_vrf_pool_table_override(&fw, &f_vrf, "trust", "ge-0/0/1.0", "", f_vrf.dst_ip),
            None
        );
        assert_eq!(
            cross_vrf_pool_table_override(
                &fw,
                &f_vrf,
                "trust",
                "ge-0/0/1.0",
                "vrf-sub",
                f_vrf.dst_ip,
            ),
            Some("vrf-wan.inet.0")
        );
        // IPv6 table resolution uses pre-computed `vrf-wan.inet6.0` (zero format!).
        assert_eq!(
            fw.source_nat_rules[2]
                .pool_routing_table_for(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
            Some("vrf-wan.inet6.0")
        );
    }

    #[test]
    fn nat_cross_vrf_pool_override_honors_to_zone_and_avoids_shadowing_19991() {
        let mut fw = ForwardingState::default();
        // Zone IDs: 1 = trust, 2 = dmz, 3 = untrust.
        fw.zone_id_to_name.insert(1, "trust".to_string());
        fw.zone_id_to_name.insert(2, "dmz".to_string());
        fw.zone_id_to_name.insert(3, "untrust".to_string());
        // ifindex 20 -> dmz (ge-0/0/2.0), ifindex 30 -> untrust (ge-0/0/0.0, vrf-wan).
        fw.ifindex_to_zone_id.insert(20, 2);
        fw.ifindex_to_zone_id.insert(30, 3);
        fw.ifindex_unambiguous_zone_id.insert(20, 2);
        fw.ifindex_unambiguous_zone_id.insert(30, 3);
        fw.ifindex_to_name.insert(20, "ge-0/0/2.0".to_string());
        fw.ifindex_to_name.insert(30, "ge-0/0/0.0".to_string());
        fw.ifindex_to_routing_instance
            .insert(30, "vrf-wan".to_string());

        let dmz_route = RouteEntryV4 {
            prefix: PrefixV4::from_net("10.20.0.0/24".parse().unwrap()),
            next_hops: vec![RouteNextHopV4 {
                next_hop: Some(Ipv4Addr::new(10, 20, 0, 1)),
                ifindex: 20,
                logical_interface_id: 0,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 0,
            mtu: 0,
            rule_priority: 0,
        };
        let wan_default = RouteEntryV4 {
            prefix: PrefixV4::from_net("0.0.0.0/0".parse().unwrap()),
            next_hops: vec![RouteNextHopV4 {
                next_hop: Some(Ipv4Addr::new(198, 51, 100, 1)),
                ifindex: 30,
                logical_interface_id: 0,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 0,
            mtu: 0,
            rule_priority: 0,
        };
        // Native default table has specific DMZ route + default WAN route;
        // vrf-wan.inet.0 also has a covering default route out untrust.
        fw.routes_v4
            .insert("inet.0".to_string(), vec![dmz_route.clone(), wan_default.clone()]);
        fw.routes_v4
            .insert("vrf-wan.inet.0".to_string(), vec![wan_default.clone()]);
        fw.routes_v4
            .insert("vrf-dmz.inet.0".to_string(), vec![dmz_route.clone()]);

        let make_flow = |src: Ipv4Addr, dst: Ipv4Addr| SessionFlow {
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            forward_key: SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_TCP,
                src_ip: IpAddr::V4(src),
                dst_ip: IpAddr::V4(dst),
                src_port: 50000,
                dst_port: 443,
                routing_domain: 0,
                discriminator: Default::default(),
            },
        };
        let f_dmz = make_flow(Ipv4Addr::new(100, 64, 0, 10), Ipv4Addr::new(10, 20, 0, 5));
        let f_wan = make_flow(Ipv4Addr::new(100, 64, 0, 10), Ipv4Addr::new(8, 8, 8, 8));

        // Case 1: Single trust->untrust rule with pool RI `vrf-wan` MUST NOT
        // hijack trust->dmz traffic into `vrf-wan.inet.0`.
        fw.source_nat_rules = crate::nat::parse_source_nat_rules(&[SourceNATRuleSnapshot {
            name: "wan-pool".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            pool_name: "p-wan".to_string(),
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            pool_routing_instance: "vrf-wan".to_string(),
            port_low: 10000,
            port_high: 10063,
            ..Default::default()
        }]);
        assert_eq!(
            cross_vrf_pool_table_override(&fw, &f_dmz, "trust", "ge-0/0/1.0", "", f_dmz.dst_ip),
            None,
            "trust->dmz packet must stay in native VRF, never forced into vrf-wan"
        );
        assert_eq!(
            cross_vrf_pool_table_override(&fw, &f_wan, "trust", "ge-0/0/1.0", "", f_wan.dst_ip),
            Some("vrf-wan.inet.0"),
            "trust->untrust packet must select vrf-wan.inet.0"
        );

        // Case 2: Earlier trust->dmz rule without pool RI MUST NOT shadow later
        // trust->untrust cross-VRF rule, and must still keep DMZ in native VRF.
        fw.source_nat_rules = crate::nat::parse_source_nat_rules(&[
            SourceNATRuleSnapshot {
                name: "dmz-native".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "dmz".to_string(),
                off: true,
                ..Default::default()
            },
            SourceNATRuleSnapshot {
                name: "wan-pool".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "untrust".to_string(),
                pool_name: "p-wan".to_string(),
                pool_addresses: vec!["203.0.113.10/32".to_string()],
                pool_routing_instance: "vrf-wan".to_string(),
                port_low: 10000,
                port_high: 10063,
                ..Default::default()
            },
        ]);
        assert_eq!(
            cross_vrf_pool_table_override(&fw, &f_dmz, "trust", "ge-0/0/1.0", "", f_dmz.dst_ip),
            None
        );
        assert_eq!(
            cross_vrf_pool_table_override(&fw, &f_wan, "trust", "ge-0/0/1.0", "", f_wan.dst_ip),
            Some("vrf-wan.inet.0"),
            "earlier to-dmz rule must not shadow later to-untrust cross-VRF rule"
        );

        // Case 3: Isolated subscriber VRF `vrf-sub` has ONLY DMZ route (no default
        // route); WAN route lives only in `vrf-wan.inet.0`.
        fw.routes_v4.insert("vrf-sub.inet.0".to_string(), vec![dmz_route]);
        assert_eq!(
            cross_vrf_pool_table_override(
                &fw,
                &f_dmz,
                "trust",
                "ge-0/0/1.0",
                "vrf-sub",
                f_dmz.dst_ip,
            ),
            None,
            "isolated vrf-sub DMZ traffic stays in vrf-sub"
        );
        assert_eq!(
            cross_vrf_pool_table_override(
                &fw,
                &f_wan,
                "trust",
                "ge-0/0/1.0",
                "vrf-sub",
                f_wan.dst_ip,
            ),
            Some("vrf-wan.inet.0"),
            "isolated vrf-sub WAN traffic resolves via vrf-wan.inet.0"
        );
    }

    #[test]
    fn nat_cross_vrf_pool_override_empty_vrf_and_terminal_routes_19991() {
        let mut fw = ForwardingState::default();
        fw.zone_id_to_name.insert(1, "trust".to_string());
        fw.zone_id_to_name.insert(2, "dmz".to_string());
        fw.zone_id_to_name.insert(3, "untrust".to_string());
        fw.ifindex_to_zone_id.insert(20, 2);
        fw.ifindex_to_zone_id.insert(30, 3);
        fw.ifindex_unambiguous_zone_id.insert(20, 2);
        fw.ifindex_unambiguous_zone_id.insert(30, 3);
        fw.ifindex_to_name.insert(20, "ge-0/0/2.0".to_string());
        fw.ifindex_to_name.insert(30, "ge-0/0/0.0".to_string());
        fw.ifindex_to_routing_instance
            .insert(30, "vrf-wan".to_string());

        let dmz_default = RouteEntryV4 {
            prefix: PrefixV4::from_net("0.0.0.0/0".parse().unwrap()),
            next_hops: vec![RouteNextHopV4 {
                next_hop: Some(Ipv4Addr::new(10, 20, 0, 1)),
                ifindex: 20,
                logical_interface_id: 0,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 0,
            mtu: 0,
            rule_priority: 0,
        };
        let wan_default = RouteEntryV4 {
            prefix: PrefixV4::from_net("0.0.0.0/0".parse().unwrap()),
            next_hops: vec![RouteNextHopV4 {
                next_hop: Some(Ipv4Addr::new(198, 51, 100, 1)),
                ifindex: 30,
                logical_interface_id: 0,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 0,
            mtu: 0,
            rule_priority: 0,
        };
        let discard_route = RouteEntryV4 {
            prefix: PrefixV4::from_net("192.0.2.0/24".parse().unwrap()),
            next_hops: vec![],
            discard: true,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 0,
            mtu: 0,
            rule_priority: 0,
        };
        let reject_route = RouteEntryV4 {
            prefix: PrefixV4::from_net("198.18.0.0/16".parse().unwrap()),
            next_hops: vec![],
            discard: false,
            reject: true,
            flags: 0,
            next_table: String::new(),
            preference: 0,
            mtu: 0,
            rule_priority: 0,
        };

        // Global `inet.0` has a default route to `dmz` plus specific discard/reject routes;
        // `vrf-empty` has NO table at all; `vrf-wan.inet.0` has a WAN default route out `untrust`.
        fw.routes_v4.insert(
            "inet.0".to_string(),
            vec![discard_route, reject_route, dmz_default],
        );
        fw.routes_v4
            .insert("vrf-wan.inet.0".to_string(), vec![wan_default]);
        fw.source_nat_rules = crate::nat::parse_source_nat_rules(&[SourceNATRuleSnapshot {
            name: "wan-pool".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            pool_name: "p-wan".to_string(),
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            pool_routing_instance: "vrf-wan".to_string(),
            port_low: 10000,
            port_high: 10063,
            ..Default::default()
        }]);

        let make_flow = |dst: Ipv4Addr, domain: u32| SessionFlow {
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
            dst_ip: IpAddr::V4(dst),
            forward_key: SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
                dst_ip: IpAddr::V4(dst),
                src_port: 50000,
                dst_port: 443,
                routing_domain: domain,
                discriminator: Default::default(),
            },
        };

        // (a) Empty isolated `vrf-empty` MUST NOT probe global `inet.0` (which would
        //     see `dmz_default` and suppress the cross-VRF override); instead it
        //     treats its absent table as `NoRoute` and resolves via `vrf-wan.inet.0`.
        let f_wan = make_flow(Ipv4Addr::new(8, 8, 8, 8), 42);
        assert_eq!(
            cross_vrf_pool_table_override(
                &fw,
                &f_wan,
                "trust",
                "ge-0/0/1.0",
                "vrf-empty",
                f_wan.dst_ip,
            ),
            Some("vrf-wan.inet.0"),
            "empty isolated VRF must treat absent table as NoRoute, never probing global inet.0"
        );

        // (b) Native DiscardRoute and RejectRoute in `inet.0` MUST NOT fall through
        //     to `vrf-wan.inet.0` even though `egress_ifindex == 0`.
        let f_discard = make_flow(Ipv4Addr::new(192, 0, 2, 10), 0);
        let f_reject = make_flow(Ipv4Addr::new(198, 18, 0, 10), 0);
        assert_eq!(
            cross_vrf_pool_table_override(
                &fw,
                &f_discard,
                "trust",
                "ge-0/0/1.0",
                "",
                f_discard.dst_ip,
            ),
            None,
            "native DiscardRoute must never fall through to cross-VRF pool table"
        );
        assert_eq!(
            cross_vrf_pool_table_override(
                &fw,
                &f_reject,
                "trust",
                "ge-0/0/1.0",
                "",
                f_reject.dst_ip,
            ),
            None,
            "native RejectRoute must never fall through to cross-VRF pool table"
        );
    }
}
