//! Late-binding AppID policy, CoS forwarding-class, and PBR steering engine.
//!
//! When a session's L7 identity finalizes (classified or budget exhausted),
//! this module re-evaluates security policies carrying `dynamic-application`
//! or `application-category` constraints as well as CoS forwarding-class and
//! PBR routing-instance steering overrides — with ZERO heap allocations on the
//! packet path.

use std::net::IpAddr;

use crate::policy::{PolicyAction, PolicyState};

use super::{DpiCatalog, DpiVerdict};

/// Effective late-binding security disposition after L7 finalization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LateBindingAction {
    /// No dynamic-application policy changed the session's disposition.
    Unchanged,
    Permit,
    Deny,
    Reject,
}

/// Zero-allocation late-binding re-evaluation outcome borrowed from `&'a PolicyState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LateBindingResult<'a> {
    pub(crate) action: LateBindingAction,
    pub(crate) policy_id: u32,
    pub(crate) policy_counter_idx: u32,
    pub(crate) log_session_init: bool,
    pub(crate) log_session_close: bool,
    /// Optional CoS forwarding-class override (`then forwarding-class <name>`).
    pub(crate) cos_forwarding_class: Option<&'a str>,
    /// Optional PBR routing-instance steering override (`then routing-instance <name>`).
    pub(crate) pbr_routing_instance: Option<&'a str>,
}

impl Default for LateBindingResult<'_> {
    fn default() -> Self {
        Self {
            action: LateBindingAction::Unchanged,
            policy_id: 0,
            policy_counter_idx: 0,
            log_session_init: false,
            log_session_close: false,
            cos_forwarding_class: None,
            pbr_routing_instance: None,
        }
    }
}

/// Immutable forward-flow tuple + zone context passed to late-binding policy re-evaluation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LateBindingPolicyContext {
    pub(crate) from_zone_id: u32,
    pub(crate) to_zone_id: u32,
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    pub(crate) protocol: u8,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    /// #19977: ICMP/ICMPv6 `(type, code)` when the hitting packet is ICMP so
    /// typed ICMP permits (e.g. `junos-icmp-ping`) match during late binding.
    pub(crate) packet_icmp: Option<(u8, u8)>,
    pub(crate) packet_len: u64,
    pub(crate) now_ns: u64,
    pub(crate) initial_policy_counter_idx: u32,
}

/// Re-evaluate security policies carrying `dynamic-application` or
/// `application-category` match conditions once DPI finalizes for a flow.
///
/// If no policy in the snapshot uses L7 dynamic-application matching, returns
/// `LateBindingAction::Unchanged` in O(1) (`!policy.has_dynamic_app_rules()`).
pub(crate) fn evaluate_late_binding_policy<'a>(
    policy: &'a PolicyState,
    catalog: &DpiCatalog,
    ctx: &LateBindingPolicyContext,
    verdict: &DpiVerdict,
) -> LateBindingResult<'a> {
    if !policy.has_dynamic_app_rules() {
        return LateBindingResult::default();
    }
    let Some(matched) = policy.evaluate_dynamic_app_rules(
        catalog,
        ctx.from_zone_id,
        ctx.to_zone_id,
        ctx.src_ip,
        ctx.dst_ip,
        ctx.protocol,
        ctx.src_port,
        ctx.dst_port,
        ctx.packet_icmp,
        verdict.app_id,
        verdict.category_id,
        verdict.proto,
        &verdict.host,
        ctx.packet_len,
        ctx.now_ns,
        ctx.initial_policy_counter_idx,
        true,
    ) else {
        return LateBindingResult::default();
    };

    let action = match matched.action {
        PolicyAction::Permit => LateBindingAction::Permit,
        PolicyAction::Deny => LateBindingAction::Deny,
        PolicyAction::Reject => LateBindingAction::Reject,
    };

    LateBindingResult {
        action,
        policy_id: matched.policy_id,
        policy_counter_idx: matched.policy_counter_idx,
        log_session_init: matched.log_session_init,
        log_session_close: matched.log_session_close,
        cos_forwarding_class: matched.cos_forwarding_class,
        pbr_routing_instance: matched.pbr_routing_instance,
    }
}
