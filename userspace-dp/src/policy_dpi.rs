//! Late-binding L7 dynamic-application and application-category policy
//! evaluation helpers (#19583).
//!
//! Zero-allocation packet path: all `dynamic-application` and
//! `application-category` strings on [`PolicyRule`] are compiled ONCE at
//! snapshot publish time (`PolicyState::bind_dpi_catalog`) into integer app IDs,
//! protocol enums, category IDs, and pre-parsed `HostPattern`s. Late-binding
//! evaluation walks all four Junos policy tiers in exact config order without
//! allocating any `Vec` or `String`, respects scheduler lease expiry, and falls
//! through to `PolicyState::default_action` when no rule matches.

use std::net::IpAddr;

use smallvec::SmallVec;

use crate::dpi::catalog::HostPattern;
use crate::dpi::{DpiCatalog, InlineHostBuf, L7Proto};
use crate::policy::{
    counter_handle, zone_pair_key, PolicyAction, PolicyRule, PolicyState,
    DEFAULT_POLICY_COUNTER_IDX, DEFAULT_POLICY_SENTINEL_ID,
};

/// Pre-compiled L7 dynamic-application & application-category matcher stored on
/// [`PolicyRule`]. Built once per snapshot in [`PolicyState::bind_dpi_catalog`]
/// so packet-path evaluation performs zero heap allocations and zero string
/// case-folding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CompiledDynamicAppMatch {
    pub(crate) compiled: bool,
    pub(crate) has_app_constraint: bool,
    pub(crate) app_match_any: bool,
    pub(crate) app_match_unknown: bool,
    pub(crate) app_ids: SmallVec<[u16; 4]>,
    pub(crate) protos: SmallVec<[L7Proto; 4]>,
    pub(crate) host_patterns: Vec<HostPattern>,
    pub(crate) has_cat_constraint: bool,
    pub(crate) cat_match_any: bool,
    pub(crate) cat_ids: SmallVec<[u16; 4]>,
    pub(crate) cat_names_lower: Vec<String>,
}

/// #20112 (N42-F3): strip `sni:` or `host:` case-insensitively so mixed-case
/// dynamic-application tokens accepted by the Go compiler (e.g. `SNI:host`,
/// `HOST:host`) compile identically to lowercase prefixes in the dataplane.
#[inline]
fn strip_host_prefix_ascii_ci(s: &str) -> Option<&str> {
    if s.len() >= 4 && s.as_bytes()[..4].eq_ignore_ascii_case(b"sni:") {
        Some(&s[4..])
    } else if s.len() >= 5 && s.as_bytes()[..5].eq_ignore_ascii_case(b"host:") {
        Some(&s[5..])
    } else {
        None
    }
}

impl CompiledDynamicAppMatch {
    pub(crate) fn compile(
        dynamic_applications: &[String],
        application_categories: &[String],
        catalog: &DpiCatalog,
    ) -> Self {
        let mut out = Self {
            compiled: true,
            has_app_constraint: !dynamic_applications.is_empty(),
            has_cat_constraint: !application_categories.is_empty(),
            ..Self::default()
        };
        for raw in dynamic_applications {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.eq_ignore_ascii_case("any") {
                out.app_match_any = true;
                continue;
            }
            if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("unknown") {
                out.app_match_unknown = true;
                continue;
            }
            if let Some(hp) = strip_host_prefix_ascii_ci(trimmed) {
                if let Some(parsed) = HostPattern::parse(hp) {
                    out.host_patterns.push(parsed);
                }
                continue;
            }
            if let Some(id) = catalog.resolve_app_id_by_name(trimmed) {
                if !out.app_ids.contains(&id) {
                    out.app_ids.push(id);
                }
            }
            if let Some(proto) = L7Proto::from_name(trimmed) {
                if !out.protos.contains(&proto) {
                    out.protos.push(proto);
                }
            }
        }
        for raw in application_categories {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.eq_ignore_ascii_case("any") {
                out.cat_match_any = true;
                continue;
            }
            if let Some(cat_id) = catalog.resolve_category_id_by_name(trimmed) {
                if !out.cat_ids.contains(&cat_id) {
                    out.cat_ids.push(cat_id);
                }
            }
            let lower = trimmed.to_ascii_lowercase();
            if !out.cat_names_lower.contains(&lower) {
                out.cat_names_lower.push(lower);
            }
        }
        out
    }

    #[inline]
    pub(crate) fn matches(
        &self,
        catalog: &DpiCatalog,
        app_id: u16,
        category_id: u16,
        proto: L7Proto,
        host: &InlineHostBuf,
    ) -> bool {
        if self.has_app_constraint {
            let app_ok = self.app_match_any
                || (self.app_match_unknown && app_id == 0 && proto == L7Proto::Unknown)
                || (app_id != 0 && self.app_ids.contains(&app_id))
                || (proto != L7Proto::Unknown && self.protos.contains(&proto))
                || (!host.is_empty()
                    && self
                        .host_patterns
                        .iter()
                        .any(|hp| hp.matches_host_buf(host)));
            if !app_ok {
                return false;
            }
        }
        if self.has_cat_constraint {
            if self.cat_match_any {
                return true;
            }
            let resolved_cat = if category_id != 0 {
                category_id
            } else if app_id != 0 {
                catalog.category_id_for_app(app_id)
            } else {
                catalog.category_id_for_proto(proto)
            };
            if resolved_cat != 0 && self.cat_ids.contains(&resolved_cat) {
                return true;
            }
            let proto_cat = proto.default_category();
            if !proto_cat.is_empty()
                && self
                    .cat_names_lower
                    .iter()
                    .any(|c| c.as_str() == proto_cat)
            {
                return true;
            }
            return false;
        }
        true
    }
}

/// Zero-allocation result of matching a security policy rule (or implicit
/// default policy) once L7 classification finalizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DynamicPolicyMatch<'a> {
    pub(crate) action: PolicyAction,
    pub(crate) policy_id: u32,
    pub(crate) policy_counter_idx: u32,
    pub(crate) log_session_init: bool,
    pub(crate) log_session_close: bool,
    pub(crate) cos_forwarding_class: Option<&'a str>,
    pub(crate) pbr_routing_instance: Option<&'a str>,
}

impl PolicyRule {
    /// True when this rule carries at least one L7 `dynamic-application` or
    /// `application-category` match criterion.
    #[inline]
    pub(crate) fn has_dynamic_app_match(&self) -> bool {
        !self.dynamic_applications.is_empty() || !self.application_categories.is_empty()
    }

    /// Zero-alloc check whether a finalized L7 classification satisfies this
    /// rule's `dynamic-application` and `application-category` match conditions.
    #[inline]
    pub(crate) fn matches_dynamic_app(
        &self,
        catalog: &DpiCatalog,
        app_id: u16,
        category_id: u16,
        proto: L7Proto,
        host: &InlineHostBuf,
    ) -> bool {
        if !self.has_dynamic_app_match() {
            return true;
        }
        if self.compiled_dpi.compiled {
            return self
                .compiled_dpi
                .matches(catalog, app_id, category_id, proto, host);
        }
        // Fallback only for unit tests that skipped `bind_dpi_catalog`:
        CompiledDynamicAppMatch::compile(
            &self.dynamic_applications,
            &self.application_categories,
            catalog,
        )
        .matches(catalog, app_id, category_id, proto, host)
    }
}

impl PolicyState {
    /// Pre-compile all `dynamic-application` / `application-category` matchers
    /// against `catalog` and stamp `self.dpi_enabled` once at snapshot publish.
    pub(crate) fn bind_dpi_catalog(&mut self, catalog: &DpiCatalog) {
        self.dpi_enabled = catalog.enabled;
        if !self.has_dynamic_app_rules {
            return;
        }
        for rule in &mut self.rules {
            if rule.has_dynamic_app_match() {
                rule.compiled_dpi = CompiledDynamicAppMatch::compile(
                    &rule.dynamic_applications,
                    &rule.application_categories,
                    catalog,
                );
            }
        }
    }

    /// True iff any rule in this policy snapshot carries a `dynamic-application`
    /// or `application-category` match criterion.
    #[inline]
    pub(crate) fn has_dynamic_app_rules(&self) -> bool {
        self.has_dynamic_app_rules
    }

    /// #20035: whether any rule applicable to `(from_zone_id, to_zone_id)`
    /// carries an `sni:`/`host:` dynamic-application pattern. Used when
    /// revalidating an established flow on a replica that did not retain the
    /// original SNI/Host string so an unrelated commit does not falsely revoke
    /// a host-permitted session.
    pub(crate) fn zone_pair_has_host_dynamic_rules(
        &self,
        from_zone_id: u32,
        to_zone_id: u32,
    ) -> bool {
        if !self.has_dynamic_app_rules {
            return false;
        }
        let has_host = |idx: usize| -> bool {
            self.rules
                .get(idx)
                .is_some_and(|r| !r.compiled_dpi.host_patterns.is_empty())
        };
        let pair_key = zone_pair_key(from_zone_id, to_zone_id);
        if self
            .zone_pair_index
            .get(&pair_key)
            .is_some_and(|v| v.iter().copied().any(has_host))
        {
            return true;
        }
        if self
            .from_any_index
            .get(&to_zone_id)
            .is_some_and(|v| v.iter().copied().any(has_host))
        {
            return true;
        }
        if self
            .to_any_index
            .get(&from_zone_id)
            .is_some_and(|v| v.iter().copied().any(has_host))
        {
            return true;
        }
        if self.both_any_indices.iter().copied().any(has_host) {
            return true;
        }
        self.global_indices.iter().copied().any(|idx| {
            self.rules.get(idx).is_some_and(|r| {
                r.global_from_zone.matches(from_zone_id)
                    && r.global_to_zone.matches(to_zone_id)
                    && !r.compiled_dpi.host_patterns.is_empty()
            })
        })
    }

    /// Zero-allocation Junos tier walk once L7 classification finalizes
    /// (classified OR `FinalizedUnknown`).
    ///
    /// Walks all four Junos policy tiers in exact config precedence order:
    /// 1. Exact `(from_zone_id, to_zone_id)` pair
    /// 2. Single-wildcard `from-zone any` + `to-zone any` merged in ascending
    ///    rule-index (config) order
    /// 3. `from-zone any to-zone any`
    /// 4. `junos-global` filtered by `global_from_zone` / `global_to_zone`
    /// 5. Implicit `self.default_action` (`DEFAULT_POLICY_SENTINEL_ID`) when no
    ///    rule matches (fail-closed — never leaks a provisional permit).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_dynamic_app_rules<'a>(
        &'a self,
        catalog: &DpiCatalog,
        from_zone_id: u32,
        to_zone_id: u32,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        packet_icmp: Option<(u8, u8)>,
        app_id: u16,
        category_id: u16,
        proto: L7Proto,
        host: &InlineHostBuf,
        packet_len: u64,
        now_ns: u64,
        initial_policy_counter_idx: u32,
        count_hits: bool,
    ) -> Option<DynamicPolicyMatch<'a>> {
        if !self.has_dynamic_app_rules || from_zone_id == 0 || to_zone_id == 0 {
            return None;
        }
        let scheduler_expired = self.scheduler_rules_expired_at(now_ns);
        let try_rule = |idx: usize| -> Option<DynamicPolicyMatch<'a>> {
            let rule = &self.rules[idx];
            let scheduler_unknown = scheduler_expired && !rule.scheduler_name.is_empty();
            if (scheduler_unknown && rule.action == PolicyAction::Permit)
                || (!scheduler_unknown && rule.inactive)
            {
                return None;
            }
            if !self.rule_l3_l4_matches_for_dpi(
                rule,
                src_ip,
                dst_ip,
                protocol,
                src_port,
                dst_port,
                packet_icmp,
            ) {
                return None;
            }
            if !rule.matches_dynamic_app(catalog, app_id, category_id, proto, host) {
                return None;
            }
            let handle = counter_handle(idx);
            if count_hits && (rule.has_dynamic_app_match() || handle != initial_policy_counter_idx)
            {
                rule.hit_counter.add(packet_len);
            }
            Some(DynamicPolicyMatch {
                action: rule.action,
                policy_id: rule.policy_id,
                policy_counter_idx: handle,
                log_session_init: rule.log_session_init,
                log_session_close: rule.log_session_close,
                cos_forwarding_class: rule.cos_forwarding_class.as_deref(),
                pbr_routing_instance: rule.pbr_routing_instance.as_deref(),
            })
        };

        // Tier 0: exact zone-pair in config order.
        let pair_key = zone_pair_key(from_zone_id, to_zone_id);
        if let Some(exact) = self.zone_pair_index.get(&pair_key) {
            for &idx in exact {
                if let Some(m) = try_rule(idx) {
                    return Some(m);
                }
            }
        }

        // Tier 1: single-wildcard merge (`from-zone any` + `to-zone any`) in
        // exact ascending config order (matches `evaluate_policy_result_counted`).
        let from_any = self
            .from_any_index
            .get(&to_zone_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let to_any = self
            .to_any_index
            .get(&from_zone_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut i = 0usize;
        let mut j = 0usize;
        while i < from_any.len() || j < to_any.len() {
            let idx = if j >= to_any.len() || (i < from_any.len() && from_any[i] <= to_any[j]) {
                let v = from_any[i];
                i += 1;
                v
            } else {
                let v = to_any[j];
                j += 1;
                v
            };
            if let Some(m) = try_rule(idx) {
                return Some(m);
            }
        }

        // Tier 2: `from-zone any to-zone any` in config order.
        for &idx in &self.both_any_indices {
            if let Some(m) = try_rule(idx) {
                return Some(m);
            }
        }

        // Tier 3: `junos-global` in global config order.
        for &idx in &self.global_indices {
            let rule = &self.rules[idx];
            if !rule.global_from_zone.matches(from_zone_id)
                || !rule.global_to_zone.matches(to_zone_id)
            {
                continue;
            }
            if let Some(m) = try_rule(idx) {
                return Some(m);
            }
        }

        // Tier 4: implicit default policy (fail-closed when default is deny).
        if count_hits && initial_policy_counter_idx != DEFAULT_POLICY_COUNTER_IDX {
            self.default_counter.add(packet_len);
        }
        Some(DynamicPolicyMatch {
            action: self.default_action,
            policy_id: DEFAULT_POLICY_SENTINEL_ID,
            policy_counter_idx: DEFAULT_POLICY_COUNTER_IDX,
            log_session_init: self.default_log_session_init,
            log_session_close: self.default_log_session_close,
            cos_forwarding_class: None,
            pbr_routing_instance: None,
        })
    }
}
