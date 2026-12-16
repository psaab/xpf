//! CGNAT source-NAT rule helpers: strict subscriber-side automatic hairpinning
//! scope checks (RFC 4787), cross-VRF pool `routing-instance` FIB table
//! resolution, and pool `exclude <prefix>` compilation (#19581).

use super::*;

impl SourceNatRule {
    /// #19581 C1 / R2-2: strict subscriber-side ingress match for RFC 4787
    /// automatic hairpinning. Rejects WAN/untrust arrivals (`to_zone`,
    /// `to_interface`, `to_routing_instance`) and third-VRF arrivals even when
    /// `from_zone` is empty so unsolicited external packets can NEVER hit
    /// `Hairpin`.
    pub(crate) fn matches_hairpin_subscriber_ingress(
        &self,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_ri: &str,
        src_ip: IpAddr,
    ) -> bool {
        if !self.from_zone.is_empty() && self.from_zone != ingress_zone {
            return false;
        }
        if !self.to_zone.is_empty()
            && self.to_zone != self.from_zone
            && ingress_zone == self.to_zone
        {
            return false;
        }
        if !self.from_interface.is_empty() && self.from_interface != ingress_ifname {
            return false;
        }
        if !self.to_interface.is_empty()
            && self.to_interface != self.from_interface
            && ingress_ifname == self.to_interface
        {
            return false;
        }
        if !crate::nat::nat_ri_matches(&self.from_routing_instance, ingress_ri) {
            return false;
        }
        if !self.to_routing_instance.is_empty()
            && self.to_routing_instance != self.from_routing_instance
            && crate::nat::nat_ri_matches(&self.to_routing_instance, ingress_ri)
        {
            return false;
        }
        if self.source_constrained {
            let src_ok = match src_ip {
                IpAddr::V4(v4) => crate::prefix::nets_match(true, false, &self.source_v4, v4),
                IpAddr::V6(v6) => crate::prefix::nets_match(true, false, &self.source_v6, v6),
            };
            if !src_ok {
                return false;
            }
        }
        true
    }

    /// #19581 M2: strict pre-routing ingress + tuple match for cross-VRF
    /// source-NAT pool `routing-instance` FIB override. Evaluates full ingress
    /// scope (including `from_routing_instance` sentinel), source/destination
    /// prefixes, and L4 selectors so earlier `off` or non-VRF rules shadow
    /// later cross-VRF rules in exact config order.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn matches_cross_vrf_ingress_and_tuple(
        &self,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_ri: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        if !self.from_zone.is_empty() && self.from_zone != ingress_zone {
            return false;
        }
        if !self.from_interface.is_empty() && self.from_interface != ingress_ifname {
            return false;
        }
        if !crate::nat::nat_ri_matches(&self.from_routing_instance, ingress_ri) {
            return false;
        }
        if !self.address_matches(src_ip, dst_ip) {
            return false;
        }
        self.l4_matches(false, protocol, src_port, dst_port, false, None, false) != L4Match::NoMatch
    }

    /// #19991: true iff this rule constrains its egress (`to`) scope via zone,
    /// interface, or routing-instance.
    #[inline]
    pub(crate) fn has_to_scope(&self) -> bool {
        !self.to_zone.is_empty()
            || !self.to_interface.is_empty()
            || !self.to_routing_instance.is_empty()
    }

    /// #19991: verify that a candidate egress context satisfies this rule's
    /// authored `to_zone`, `to_interface`, and `to_routing_instance` scope.
    #[inline]
    pub(crate) fn matches_to_scope(
        &self,
        to_zone: &str,
        to_ifname: &str,
        to_config_ifname: &str,
        to_ri: &str,
    ) -> bool {
        if !self.to_zone.is_empty() && self.to_zone != to_zone {
            return false;
        }
        if !self.to_interface.is_empty()
            && self.to_interface != to_ifname
            && self.to_interface != to_config_ifname
        {
            return false;
        }
        crate::nat::nat_ri_matches(&self.to_routing_instance, to_ri)
    }

    /// #19581 M2: pre-computed canonical FIB table name for `target_ip` family.
    #[inline]
    pub(crate) fn pool_routing_table_for(&self, target_ip: IpAddr) -> Option<&str> {
        match target_ip {
            IpAddr::V4(_) => self.pool_routing_table_v4.as_deref(),
            IpAddr::V6(_) => self.pool_routing_table_v6.as_deref(),
        }
    }
}

/// #20072: revalidate (and when `ReserveForWorker`, atomically confirm/re-reserve)
/// an automatic RFC 4787 hairpin SNAT translation directly against the matched
/// hairpin pool rule `rule` (which has `to_zone = wan` while the hairpinned flow
/// stays intra-zone `trust -> trust`).
#[expect(
    clippy::too_many_arguments,
    reason = "#20072: mirrors revalidate_and_reserve_source_nat_translation for single-rule hairpin validation"
)]
pub(crate) fn revalidate_and_reserve_hairpin_source_nat_rule(
    iface_allocs: &InterfaceNatAllocators,
    rule: &SourceNatRule,
    scope: &NatScopeCtx<'_>,
    from_zone: &str,
    _to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    routing_scope: u32,
    packet_icmp: Option<(u8, u8)>,
    translated_src: IpAddr,
    translated_src_port: Option<u16>,
    mode: RevalidationReserveMode,
    now_ns: u64,
) -> SourceNatRevalidationOutcome {
    if !rule.pool_mode || rule.off || rule.lenient_match_dropped || rule.pool_failure.is_some() {
        return SourceNatRevalidationOutcome::GeometryMismatch;
    }
    let Some(addr_index) = rule.pool_index_of(translated_src) else {
        return SourceNatRevalidationOutcome::GeometryMismatch;
    };
    let icmp_query_pat =
        matches!(protocol, PROTO_ICMP | PROTO_ICMPV6) && translated_src_port.is_some();
    let is_addr_only = rule.no_translation
        || (!icmp_query_pat && !crate::ip_proto::has_l4_ports(protocol) && packet_icmp.is_none());
    let matched = if is_addr_only {
        if let Some(det) = rule.deterministic_v4 {
            let IpAddr::V4(src_v4) = src_ip else {
                return SourceNatRevalidationOutcome::GeometryMismatch;
            };
            let Some((ip_idx, _)) = deterministic_indices_v4(&det, src_v4) else {
                return SourceNatRevalidationOutcome::GeometryMismatch;
            };
            if rule.pool_addresses_v4.get(ip_idx).copied().map(IpAddr::V4) != Some(translated_src) {
                return SourceNatRevalidationOutcome::GeometryMismatch;
            }
        }
        if translated_src_port.is_some() {
            return SourceNatRevalidationOutcome::GeometryMismatch;
        }
        MatchedSourceNatTranslation::PoolAddressOnly { rule, addr_index }
    } else {
        let Some(port) = translated_src_port else {
            return SourceNatRevalidationOutcome::GeometryMismatch;
        };
        if let Some(det) = rule.deterministic_v4 {
            let (IpAddr::V4(src_v4), IpAddr::V4(translated_v4)) = (src_ip, translated_src) else {
                return SourceNatRevalidationOutcome::GeometryMismatch;
            };
            let Some((ip_idx, block_idx)) = deterministic_indices_v4(&det, src_v4) else {
                return SourceNatRevalidationOutcome::GeometryMismatch;
            };
            let Some(&expected_addr) = rule.pool_addresses_v4.get(ip_idx) else {
                return SourceNatRevalidationOutcome::GeometryMismatch;
            };
            let port_start = rule.pool_port_low as u32 + block_idx * det.block_size as u32;
            let port_end = (port_start + det.block_size as u32 - 1).min(rule.pool_port_high as u32);
            if translated_v4 != expected_addr || !(port_start..=port_end).contains(&(port as u32)) {
                return SourceNatRevalidationOutcome::GeometryMismatch;
            }
        } else if !(rule.pool_port_low..=rule.pool_port_high).contains(&port) {
            return SourceNatRevalidationOutcome::GeometryMismatch;
        }
        MatchedSourceNatTranslation::PoolPort {
            rule,
            addr_index,
            port,
        }
    };
    if mode == RevalidationReserveMode::Skip {
        return SourceNatRevalidationOutcome::Valid;
    }
    let flow = SourceNatFlowKey {
        protocol,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        routing_scope,
    };
    revalidate_matched_source_nat_translation(
        iface_allocs,
        &[],
        matched,
        flow,
        scope,
        from_zone,
        rule.to_zone.as_str(),
        translated_src,
        translated_src_port,
        src_port,
        mode,
        now_ns,
    )
}

/// Apply `#19581` pool `exclude <prefix>`, cross-VRF `routing-instance` FIB
/// table pre-computation, and `PbaConfig` from a `SourceNATRuleSnapshot`.
/// Returns `true` if any exclusion entry failed to parse (fail-closed).
pub(super) fn apply_cgnat_pool_snapshot(
    rule: &mut SourceNatRule,
    snap: &SourceNATRuleSnapshot,
) -> bool {
    let mut invalid = false;
    if !snap.pool_exclude_addresses.is_empty() {
        let mut excl_v4: Vec<PrefixV4> = Vec::new();
        let mut excl_v6: Vec<PrefixV6> = Vec::new();
        let mut excl_ranges_v4: Vec<(u32, u32)> = Vec::new();
        let mut excl_ranges_v6: Vec<(u128, u128)> = Vec::new();
        for ex_str in &snap.pool_exclude_addresses {
            let trimmed = ex_str.trim();
            if let Some((lo_s, hi_s)) = trimmed.split_once(" to ") {
                match (lo_s.trim().parse::<IpAddr>(), hi_s.trim().parse::<IpAddr>()) {
                    (Ok(IpAddr::V4(lo)), Ok(IpAddr::V4(hi))) if u32::from(lo) <= u32::from(hi) => {
                        excl_ranges_v4.push((u32::from(lo), u32::from(hi)));
                    }
                    (Ok(IpAddr::V6(lo)), Ok(IpAddr::V6(hi))) if u128::from(lo) <= u128::from(hi) => {
                        excl_ranges_v6.push((u128::from(lo), u128::from(hi)));
                    }
                    _ => {
                        invalid = true;
                    }
                }
            } else if let Ok(net) = trimmed.parse::<IpNet>() {
                match net {
                    IpNet::V4(v4) => excl_v4.push(PrefixV4::from_net(v4)),
                    IpNet::V6(v6) => excl_v6.push(PrefixV6::from_net(v6)),
                }
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => excl_v4.push(PrefixV4::from_net(
                        Ipv4Net::new(v4, 32).expect("valid /32"),
                    )),
                    IpAddr::V6(v6) => excl_v6.push(PrefixV6::from_net(
                        Ipv6Net::new(v6, 128).expect("valid /128"),
                    )),
                }
            } else {
                invalid = true;
            }
        }
        if !excl_v4.is_empty() || !excl_ranges_v4.is_empty() {
            rule.pool_addresses_v4.retain(|ip| {
                let v = u32::from(*ip);
                !excl_v4.iter().any(|p| p.contains(*ip))
                    && !excl_ranges_v4.iter().any(|&(lo, hi)| v >= lo && v <= hi)
            });
        }
        if !excl_v6.is_empty() || !excl_ranges_v6.is_empty() {
            rule.pool_addresses_v6.retain(|ip| {
                let v = u128::from(*ip);
                !excl_v6.iter().any(|p| p.contains(*ip))
                    && !excl_ranges_v6.iter().any(|&(lo, hi)| v >= lo && v <= hi)
            });
        }
    }
    rule.pool_routing_instance = snap.pool_routing_instance.clone();
    if !rule.pool_routing_instance.is_empty() {
        if rule.pool_routing_instance == "default"
            || rule.pool_routing_instance == "main"
            || rule.pool_routing_instance == crate::nat::NAT_DEFAULT_ROUTING_INSTANCE_WIRE
        {
            rule.pool_routing_table_v4 = Some("inet.0".to_string());
            rule.pool_routing_table_v6 = Some("inet6.0".to_string());
        } else {
            rule.pool_routing_table_v4 = Some(format!("{}.inet.0", rule.pool_routing_instance));
            rule.pool_routing_table_v6 = Some(format!("{}.inet6.0", rule.pool_routing_instance));
        }
    }
    rule.pba_config = PbaConfig {
        block_size: if snap.deterministic_mode == 0 && !rule.no_translation {
            snap.pba_block_size
        } else {
            0
        },
        max_blocks_per_host: snap.pba_max_blocks_per_host,
        active_block_timeout_ns: u64::from(snap.pba_active_block_timeout_secs)
            .saturating_mul(NS_PER_SEC),
        block_hold_down_ns: u64::from(snap.pba_block_hold_down_secs).saturating_mul(NS_PER_SEC),
        port_overloading_factor: snap.port_overloading_factor,
    };
    invalid
}
