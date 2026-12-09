//! #16021 (ZP-07): a `NoRoute` frame must adjudicate the known ingress's
//! deny rules and the egress-unconstrained tiers before the implicit
//! default policy decides.
//!
//! Before this, `evaluate_policy_result_l3_aware_unresolved_egress` skipped
//! the whole tier walk for `to_id == 0`, so under `default-policy
//! permit-all` a NoRoute packet was delegated to the kernel FIB — whose
//! route the userspace FIB did not have (flap / FIB-not-loaded / capped
//! learned-route import) — and an explicit deny the packet's ingress +
//! L3/L4 identity matched was never evaluated. These cells drive
//! `noroute_policy_denial` with `egress_ifindex == 0`, the base NoRoute
//! shape the arm adjudicates.
//!
//! Eligible on NoRoute (#16021, #19239):
//!   * Tier 0 (deny-only): exact-pair DENY/REJECT from the known ingress
//!     (`from-zone <from> to-zone <z>` for transit zones `<z>`).
//!   * Tier 1: `from-zone any to-zone <z>` DENY/REJECT (transit zones `<z>`,
//!     deny-only) merged in config order with `from-zone <from> to-zone any`
//!     (PERMIT/DENY/REJECT).
//!   * Tier 2: `from-zone any to-zone any` (PERMIT/DENY/REJECT).
//!   * Tier 3 (`junos-global`, `global_from_zone` still matching `<from>`):
//!     egress-unconstrained (`Any`) PERMIT/DENY/REJECT and to-zone-scoped
//!     (`Zones(...)` covering at least one transit zone) DENY/REJECT, in
//!     global config order.
//!
//! Ineligible on NoRoute: all egress-scoped PERMITs (exact-pair, `from-zone
//! any to-zone <z>`, and to-zone-scoped `junos-global`), host-only
//! (`to-zone junos-host`) and functional-zone-only denies, and rules scoped
//! to a different ingress zone.

use super::noroute_policy_denial;
use crate::policy::{PolicyAction, PolicyState, parse_policy_state};
use crate::{PolicyApplicationSnapshot, PolicyRuleSnapshot};
use rustc_hash::FxHashMap;
use std::net::IpAddr;

const LAN: u32 = 11;
const WAN: u32 = 12;
const UNZONED: u32 = 0;

fn zones() -> FxHashMap<String, u32> {
    let mut m = FxHashMap::default();
    m.insert("lan".to_string(), LAN);
    m.insert("wan".to_string(), WAN);
    m
}

fn src() -> IpAddr {
    "10.0.61.100".parse().expect("src")
}
fn dst() -> IpAddr {
    "172.16.80.200".parse().expect("dst")
}

fn rule(name: &str, from_zone: &str, to_zone: &str, action: &str) -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: name.to_string(),
        from_zone: from_zone.to_string(),
        to_zone: to_zone.to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: action.to_string(),
        ..Default::default()
    }
}

fn global_rule(name: &str, match_from: &str, match_to: &str, action: &str) -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        match_from_zone: match_from.to_string(),
        match_to_zone: match_to.to_string(),
        ..rule(name, "junos-global", "junos-global", action)
    }
}

fn verdict(state: &PolicyState) -> Option<crate::policy::PolicyEvaluationResult> {
    noroute_policy_denial(
        state,
        LAN,
        UNZONED,
        0,
        src(),
        dst(),
        6,
        Some((40000, 443)),
        None,
        64,
    )
}

/// THE DECISIVE CELL (#16021): userspace route withdrawn, kernel route
/// retained, default permit-all + an explicit egress-unconstrained deny.
///
/// FAIL-ON-REVERT: restoring the `to_id == 0` tier-gate skip makes every
/// deny below return the default PERMIT, so `verdict` is `None` (kernel
/// delegation) and this reds — the explicit deny bypassed to the kernel FIB.
#[test]
fn noroute_explicit_deny_beats_default_permit_16021() {
    // `from-zone lan to-zone any deny` — egress unconstrained.
    let state = parse_policy_state(
        "permit",
        &[rule("deny-lan-any", "lan", "any", "deny")],
        &zones(),
    );
    let v = verdict(&state).expect("to-zone any deny must deny the NoRoute frame");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[0].policy_id);

    // `from-zone any to-zone any deny` — both sides unconstrained.
    let state = parse_policy_state(
        "permit",
        &[rule("deny-any-any", "any", "any", "deny")],
        &zones(),
    );
    let v = verdict(&state).expect("both-any deny must deny the NoRoute frame");
    assert_eq!(v.action, PolicyAction::Deny);

    // Unscoped `junos-global deny`.
    let state = parse_policy_state(
        "permit",
        &[rule("deny-global", "junos-global", "junos-global", "deny")],
        &zones(),
    );
    let v = verdict(&state).expect("unscoped global deny must deny the NoRoute frame");
    assert_eq!(v.action, PolicyAction::Deny);

    // `junos-global` scoped only on the from side (`match from-zone lan`).
    let state = parse_policy_state(
        "permit",
        &[global_rule("deny-global-lan", "lan", "", "deny")],
        &zones(),
    );
    let v = verdict(&state).expect("from-scoped global deny must deny the NoRoute frame");
    assert_eq!(v.action, PolicyAction::Deny);

    // REJECT is a denial too: it must not delegate.
    let state = parse_policy_state(
        "permit",
        &[rule("reject-lan-any", "lan", "any", "reject")],
        &zones(),
    );
    let v = verdict(&state).expect("to-zone any reject must deny the NoRoute frame");
    assert_eq!(v.action, PolicyAction::Reject);
}

/// THE FOLD CELL (#16021): `trust->untrust deny` — here lan->wan — is an
/// exact-pair deny from the known ingress. The packet's destination is
/// exactly the kernel-routable destination that would egress wan, so the
/// deny adjudicates on NoRoute even though the egress zone is unknown.
///
/// FAIL-ON-REVERT: dropping the deny-only exact-pair tier (or the
/// `exact_pair_deny_by_from` index) makes this return the default PERMIT
/// (`None`, kernel delegation) and this reds.
#[test]
fn noroute_exact_pair_deny_from_known_ingress_denies_16021() {
    // The issue's shape: default permit-all + explicit trust->untrust deny.
    let state = parse_policy_state(
        "permit",
        &[rule("deny-lan-wan", "lan", "wan", "deny")],
        &zones(),
    );
    let v = verdict(&state).expect("exact-pair lan->wan deny must deny the NoRoute frame");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[0].policy_id);
    // Counted exactly once against the denying rule.
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 1);

    // REJECT adjudicates the same way.
    let state = parse_policy_state(
        "permit",
        &[rule("reject-lan-wan", "lan", "wan", "reject")],
        &zones(),
    );
    let v = verdict(&state).expect("exact-pair lan->wan reject must deny the NoRoute frame");
    assert_eq!(v.action, PolicyAction::Reject);

    // A deny from a DIFFERENT ingress zone does not fire.
    let state = parse_policy_state(
        "permit",
        &[rule("deny-wan-lan", "wan", "lan", "deny")],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "an exact-pair deny of another ingress must not adjudicate this flow"
    );

    // L3 still gates: a deny for another destination does not fire.
    let mut scoped = rule("deny-lan-wan-other", "lan", "wan", "deny");
    scoped.destination_addresses = vec!["203.0.113.0/24".to_string()];
    let state = parse_policy_state("permit", &[scoped], &zones());
    assert!(
        verdict(&state).is_none(),
        "an exact-pair deny whose destination does not match must not fire"
    );

    // Flowless fails closed against a port-bearing exact-pair deny.
    let mut port_deny = rule("deny-lan-wan-https", "lan", "wan", "deny");
    port_deny.application_terms = vec![PolicyApplicationSnapshot {
        name: "tcp-443".to_string(),
        protocol: "tcp".to_string(),
        source_port: String::new(),
        destination_port: "443".to_string(),
        icmp_type: None,
        icmp_code: None,
        inactivity_timeout: None,
    }];
    let state = parse_policy_state("permit", &[port_deny], &zones());
    let flowless = noroute_policy_denial(&state, LAN, UNZONED, 0, src(), dst(), 6, None, None, 64);
    assert!(
        flowless.is_some(),
        "a flowless packet must fail closed against the port-bearing exact-pair deny"
    );
}

/// The deny-only asymmetry: an exact-pair PERMIT never rescues a NoRoute
/// flow, and it does not shadow a lower-tier deny either — the walk
/// continues exactly as if the permit were absent (#7480).
#[test]
fn noroute_exact_pair_permit_stays_delegated_16021() {
    // Default-deny + exact-pair permit only: still dropped by the default.
    let state = parse_policy_state(
        "deny",
        &[rule("permit-lan-wan", "lan", "wan", "permit")],
        &zones(),
    );
    let v = verdict(&state).expect("default-deny must still drop; the permit must not rescue");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 0);

    // Exact-pair permit configured BEFORE a to-zone-any deny: the deny
    // still adjudicates (the permit is skipped, not a first-match win).
    let state = parse_policy_state(
        "permit",
        &[
            rule("permit-lan-wan", "lan", "wan", "permit"),
            rule("deny-lan-any", "lan", "any", "deny"),
        ],
        &zones(),
    );
    let v = verdict(&state).expect("the to-any deny must fire past the skipped exact permit");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[1].policy_id);

    // The deny-only exact tier is most specific: it beats a to-any permit.
    let state = parse_policy_state(
        "deny",
        &[
            rule("permit-lan-any", "lan", "any", "permit"),
            rule("deny-lan-wan", "lan", "wan", "deny"),
        ],
        &zones(),
    );
    let v = verdict(&state).expect("the exact-pair deny must beat the to-any permit");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[1].policy_id);
}

/// The remaining egress-constrained shapes stay ineligible without an
/// egress zone: egress-scoped PERMITs (exact-pair, `from-zone any to-zone
/// <z>`, and to-zone-scoped `junos-global`) must never rescue a default-deny
/// box or shadow a lower-tier deny, and a from-scoped global for a different
/// ingress must not match (#16021, #19239).
#[test]
fn noroute_egress_constrained_rules_stay_ineligible_16021() {
    // `from-zone any to-zone wan permit` must not rescue under default-deny.
    let state = parse_policy_state(
        "deny",
        &[rule("permit-any-wan", "any", "wan", "permit")],
        &zones(),
    );
    let v = verdict(&state).expect("a from-any/to-zone<wan> permit must not rescue NoRoute");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 0);

    // `junos-global` with a concrete to-zone scope PERMIT must not rescue.
    let state = parse_policy_state(
        "deny",
        &[global_rule("permit-global-wan", "", "wan", "permit")],
        &zones(),
    );
    let v = verdict(&state).expect("a to-scoped global permit must not rescue NoRoute");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 0);

    // A from-scoped global for a DIFFERENT ingress does not fire.
    let state = parse_policy_state(
        "permit",
        &[global_rule("deny-global-wan-in", "wan", "", "deny")],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "a global scoped to another from-zone must not match this ingress"
    );

    // A from+to scoped global for a DIFFERENT ingress does not fire either.
    let state = parse_policy_state(
        "permit",
        &[global_rule("deny-global-wan-to-lan", "wan", "lan", "deny")],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "a from+to global scoped to another from-zone must not match this ingress"
    );

    // An eligible PERMIT decides the flow under default-deny (delegation).
    let state = parse_policy_state(
        "deny",
        &[rule("permit-lan-any", "lan", "any", "permit")],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "an egress-unconstrained permit must still delegate under default-deny"
    );

    // No eligible rule at all: the default still decides (permit delegates,
    // deny drops) — availability on a fresh boot / uncapped miss is intact.
    let state = parse_policy_state("permit", &[], &zones());
    assert!(
        verdict(&state).is_none(),
        "unmatched NoRoute keeps default-permit delegation"
    );
    let state = parse_policy_state("deny", &[], &zones());
    assert!(
        verdict(&state).is_some(),
        "unmatched NoRoute keeps default-deny drop"
    );
}

/// First-match precedence among the eligible tiers is the normal one:
/// single-wildcard before both-any before global, config order within a tier.
#[test]
fn noroute_eligible_tiers_keep_normal_precedence_16021() {
    // to-any permit configured AFTER a both-any deny still wins (tier order).
    let state = parse_policy_state(
        "permit",
        &[
            rule("deny-any-any", "any", "any", "deny"),
            rule("permit-lan-any", "lan", "any", "permit"),
        ],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "the single-wildcard tier must beat both-any regardless of config order"
    );

    // Both-any deny beats a later global permit.
    let state = parse_policy_state(
        "deny",
        &[
            rule("permit-global", "junos-global", "junos-global", "permit"),
            rule("deny-any-any", "any", "any", "deny"),
        ],
        &zones(),
    );
    let v = verdict(&state).expect("both-any deny must beat the global permit");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[1].policy_id);

    // Within the to-any tier the first matching rule in config order wins.
    let state = parse_policy_state(
        "deny",
        &[
            rule("permit-lan-any", "lan", "any", "permit"),
            rule("deny-lan-any", "lan", "any", "deny"),
        ],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "the first to-any rule in config order must win"
    );
}

/// The L3/L4 identity still gates eligible rules: an address- or
/// port-mismatched deny must not fire, and a flowless packet fails closed
/// against a port-bearing eligible deny (#4569 association).
#[test]
fn noroute_eligible_deny_still_requires_l3_l4_match_16021() {
    // Destination-scoped deny for a different destination: no match.
    let mut scoped = rule("deny-other-dst", "lan", "any", "deny");
    scoped.destination_addresses = vec!["203.0.113.0/24".to_string()];
    let state = parse_policy_state("permit", &[scoped], &zones());
    assert!(
        verdict(&state).is_none(),
        "an eligible deny whose destination does not match must not fire"
    );

    // Port-bearing deny: flow-backed 443 matches, flow-backed 22 does not,
    // flowless fails closed via the fragment-association override.
    let mut port_deny = rule("deny-https", "lan", "any", "deny");
    port_deny.application_terms = vec![PolicyApplicationSnapshot {
        name: "tcp-443".to_string(),
        protocol: "tcp".to_string(),
        source_port: String::new(),
        destination_port: "443".to_string(),
        icmp_type: None,
        icmp_code: None,
        inactivity_timeout: None,
    }];
    let state = parse_policy_state("permit", &[port_deny], &zones());
    assert!(
        verdict(&state).is_some(),
        "443 must hit the port-bearing deny"
    );
    let v22 = noroute_policy_denial(
        &state,
        LAN,
        UNZONED,
        0,
        src(),
        dst(),
        6,
        Some((40000, 22)),
        None,
        64,
    );
    assert!(v22.is_none(), "port 22 must not hit the 443 deny");
    let flowless = noroute_policy_denial(&state, LAN, UNZONED, 0, src(), dst(), 6, None, None, 64);
    assert!(
        flowless.is_some(),
        "a flowless packet must fail closed against the port-bearing eligible deny"
    );
}

/// #19239 DECISIVE CELL (Part 1 — `from-zone any to-zone <z>` DENY/REJECT):
/// a `from-zone any to-zone <z>` DENY or REJECT must adjudicate on NoRoute
/// ahead of lower-precedence egress-unconstrained PERMITs (even under
/// `default-policy deny-all`) and ahead of `default-policy permit-all`.
///
/// FAIL-ON-REVERT: forcing `from_any` to `&[]` on `unresolved_egress` skips
/// every `from-zone any to-zone wan` deny below, hitting the lower-precedence
/// permit or default-permit (`None`, kernel FIB delegation) -> RED.
#[test]
fn noroute_from_any_to_zone_deny_beats_lower_permit_19239() {
    // 1. Blocklist ahead of `from-zone lan to-zone any permit` under default-deny.
    let mut deny_badnet = rule("deny-any-wan-badnet", "any", "wan", "deny");
    deny_badnet.destination_addresses = vec!["172.16.80.0/24".to_string()];
    let state = parse_policy_state(
        "deny",
        &[deny_badnet.clone(), rule("permit-lan-any", "lan", "any", "permit")],
        &zones(),
    );
    let v = verdict(&state).expect("earlier from-any/to-wan deny must beat later to-any permit");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[0].policy_id);
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 1);
    assert_eq!(state.rules[1].hit_counter.test_packet_count(), 0);

    // Destination outside BADNET misses the deny and delegates via to-any permit.
    let other_dst: IpAddr = "198.51.100.77".parse().expect("other dst");
    assert!(
        noroute_policy_denial(
            &state,
            LAN,
            UNZONED,
            0,
            src(),
            other_dst,
            6,
            Some((40000, 443)),
            None,
            64,
        )
        .is_none(),
        "non-matching destination must bypass the scoped deny and hit the to-any permit"
    );
    assert_eq!(state.rules[1].hit_counter.test_packet_count(), 1);

    // 2. Tier 1 `from-zone any to-zone wan deny` beats Tier 2 `both-any permit`
    //    regardless of config order (both-any placed first in snapshot).
    let state = parse_policy_state(
        "deny",
        &[
            rule("permit-any-any", "any", "any", "permit"),
            deny_badnet.clone(),
        ],
        &zones(),
    );
    let v = verdict(&state).expect("Tier 1 from-any/to-wan deny must beat Tier 2 both-any permit");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[1].policy_id);

    // 3. Tier 1 `from-zone any to-zone wan reject` beats Tier 3 `junos-global permit`
    //    and preserves PolicyAction::Reject.
    let mut reject_badnet = rule("reject-any-wan-badnet", "any", "wan", "reject");
    reject_badnet.destination_addresses = vec!["172.16.80.0/24".to_string()];
    let state = parse_policy_state(
        "deny",
        &[
            rule("permit-global", "junos-global", "junos-global", "permit"),
            reject_badnet,
        ],
        &zones(),
    );
    let v = verdict(&state).expect("Tier 1 from-any/to-wan reject must beat global permit");
    assert_eq!(v.action, PolicyAction::Reject);
    assert_eq!(v.policy_id, state.rules[1].policy_id);

    // 4. Alone under `default-policy permit-all`.
    let state = parse_policy_state("permit", &[deny_badnet], &zones());
    let v = verdict(&state).expect("from-any/to-wan deny must beat default permit-all");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[0].policy_id);

    // 5. Flowless packet fails closed against a port-bearing `from-zone any to-zone wan deny`
    //    placed ahead of a lower-precedence `from-zone lan to-zone any permit`.
    let mut port_deny = rule("deny-any-wan-https", "any", "wan", "deny");
    port_deny.application_terms = vec![PolicyApplicationSnapshot {
        name: "tcp-443".to_string(),
        protocol: "tcp".to_string(),
        source_port: String::new(),
        destination_port: "443".to_string(),
        icmp_type: None,
        icmp_code: None,
        inactivity_timeout: None,
    }];
    let state = parse_policy_state(
        "deny",
        &[port_deny, rule("permit-lan-any", "lan", "any", "permit")],
        &zones(),
    );
    let flowless = noroute_policy_denial(&state, LAN, UNZONED, 0, src(), dst(), 6, None, None, 64)
        .expect("flowless packet must fail closed against port-bearing from-any/to-wan deny");
    assert_eq!(flowless.action, PolicyAction::Deny);
    assert_eq!(flowless.policy_id, state.rules[0].policy_id);
}

/// #19239 DECISIVE CELL (Part 2 — to-zone-scoped `junos-global` DENY/REJECT):
/// a `junos-global` DENY/REJECT with a concrete to-zone scope (unscoped from,
/// matching concrete from, or plural to-zone list) must adjudicate on NoRoute
/// ahead of a later unscoped `junos-global` PERMIT (under `default-policy
/// deny-all`) and ahead of `default-policy permit-all`.
///
/// FAIL-ON-REVERT: requiring `matches!(rule.global_to_zone, GlobalZoneScope::Any)`
/// on `unresolved_egress` skips every scoped global deny below, falling through
/// to the later global permit or default-permit (`None`, kernel FIB delegation)
/// -> RED.
#[test]
fn noroute_scoped_global_deny_beats_lower_permit_19239() {
    // 1. `global match to-zone wan dst BADNET deny` before `global permit any`
    //    under default-deny.
    let mut deny_global_wan = global_rule("deny-global-wan-badnet", "", "wan", "deny");
    deny_global_wan.destination_addresses = vec!["172.16.80.0/24".to_string()];
    let state = parse_policy_state(
        "deny",
        &[
            deny_global_wan.clone(),
            rule("permit-global-any", "junos-global", "junos-global", "permit"),
        ],
        &zones(),
    );
    let v = verdict(&state).expect("earlier to-scoped global deny must beat later global permit");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[0].policy_id);
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 1);
    assert_eq!(state.rules[1].hit_counter.test_packet_count(), 0);

    // 2. `global match from-zone lan to-zone wan reject` before `global permit any`.
    let reject_global_pair = global_rule("reject-global-lan-wan", "lan", "wan", "reject");
    let state = parse_policy_state(
        "deny",
        &[
            reject_global_pair,
            rule("permit-global-any", "junos-global", "junos-global", "permit"),
        ],
        &zones(),
    );
    let v = verdict(&state)
        .expect("earlier from+to scoped global reject must beat later global permit");
    assert_eq!(v.action, PolicyAction::Reject);
    assert_eq!(v.policy_id, state.rules[0].policy_id);
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 1);

    // 3. Plural `match_to_zones` scope (`["wan", "dmz"]`) under default-permit.
    let mut z = zones();
    z.insert("dmz".to_string(), 13);
    let mut plural_deny = global_rule("deny-global-plural", "", "", "deny");
    plural_deny.match_to_zones = vec!["wan".to_string(), "dmz".to_string()];
    let state = parse_policy_state("permit", &[plural_deny], &z);
    let v = verdict(&state).expect("plural to-scoped global deny must beat default permit-all");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[0].policy_id);

    // 4. Alone under `default-policy permit-all`.
    let state = parse_policy_state("permit", &[deny_global_wan], &zones());
    let v = verdict(&state).expect("to-scoped global deny must beat default permit-all");
    assert_eq!(v.action, PolicyAction::Deny);

    // 5. Flowless packet fails closed against a port-bearing to-scoped global deny
    //    placed ahead of an unscoped global permit.
    let mut port_global_deny = global_rule("deny-global-wan-https", "", "wan", "deny");
    port_global_deny.application_terms = vec![PolicyApplicationSnapshot {
        name: "tcp-443".to_string(),
        protocol: "tcp".to_string(),
        source_port: String::new(),
        destination_port: "443".to_string(),
        icmp_type: None,
        icmp_code: None,
        inactivity_timeout: None,
    }];
    let state = parse_policy_state(
        "deny",
        &[
            port_global_deny,
            rule("permit-global-any", "junos-global", "junos-global", "permit"),
        ],
        &zones(),
    );
    let flowless = noroute_policy_denial(&state, LAN, UNZONED, 0, src(), dst(), 6, None, None, 64)
        .expect("flowless packet must fail closed against port-bearing to-scoped global deny");
    assert_eq!(flowless.action, PolicyAction::Deny);
    assert_eq!(flowless.policy_id, state.rules[0].policy_id);
}

/// #19239 PRECEDENCE GUARD: a higher-precedence egress-unconstrained PERMIT
/// MUST NOT be shadowed by a lower-precedence scoped DENY (within Tier 1 by
/// config order, across Tier 1/2 vs Tier 3, or within Tier 3 by config order).
#[test]
fn noroute_higher_precedence_unconstrained_permit_not_shadowed_19239() {
    // 1. Within Tier 1: earlier `from-zone lan to-zone any permit` beats later
    //    `from-zone any to-zone wan deny`.
    let state = parse_policy_state(
        "deny",
        &[
            rule("permit-lan-any", "lan", "any", "permit"),
            rule("deny-any-wan", "any", "wan", "deny"),
        ],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "earlier to-any permit must beat later from-any/to-wan deny in Tier 1 config order"
    );
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 1);
    assert_eq!(state.rules[1].hit_counter.test_packet_count(), 0);

    // 2. Tier 1 `to-any permit` beats Tier 3 to-scoped `junos-global deny`
    //    even if the global rule appears earlier in snapshot order.
    let state = parse_policy_state(
        "deny",
        &[
            global_rule("deny-global-wan", "lan", "wan", "deny"),
            rule("permit-lan-any", "lan", "any", "permit"),
        ],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "Tier 1 to-any permit must beat Tier 3 scoped global deny"
    );

    // 3. Tier 2 `both-any permit` beats Tier 3 to-scoped `junos-global deny`.
    let state = parse_policy_state(
        "deny",
        &[
            global_rule("deny-global-wan", "", "wan", "deny"),
            rule("permit-any-any", "any", "any", "permit"),
        ],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "Tier 2 both-any permit must beat Tier 3 scoped global deny"
    );

    // 4. Within Tier 3: earlier unscoped `junos-global permit` beats later
    //    to-scoped `junos-global deny`.
    let state = parse_policy_state(
        "deny",
        &[
            rule("permit-global-any", "junos-global", "junos-global", "permit"),
            global_rule("deny-global-wan", "lan", "wan", "deny"),
        ],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "earlier unscoped global permit must beat later to-scoped global deny"
    );
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 1);
    assert_eq!(state.rules[1].hit_counter.test_packet_count(), 0);
}

/// #19239 EXCLUSION GUARD:
///   * Egress-scoped PERMITs (`from-zone any to-zone <z> permit` and to-scoped
///     `junos-global permit`) neither rescue a NoRoute flow nor shadow a later
///     DENY, and are never counted.
///   * Host-inbound (`to-zone junos-host`) DENY rules in `from-zone any` or
///     `junos-global` are self-traffic only and MUST NOT drop transit NoRoute.
#[test]
fn noroute_scoped_permit_and_host_deny_stay_ineligible_19239() {
    // `from-zone any to-zone wan permit` before `from-zone any to-zone any deny`:
    // permit is skipped uncounted; both-any deny fires.
    let state = parse_policy_state(
        "permit",
        &[
            rule("permit-any-wan", "any", "wan", "permit"),
            rule("deny-any-any", "any", "any", "deny"),
        ],
        &zones(),
    );
    let v = verdict(&state).expect("from-any/to-wan permit must not shadow later both-any deny");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[1].policy_id);
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 0);
    assert_eq!(state.rules[1].hit_counter.test_packet_count(), 1);

    // To-scoped `junos-global permit` before unscoped `junos-global deny`:
    // scoped permit is skipped uncounted; later global deny fires.
    let state = parse_policy_state(
        "permit",
        &[
            global_rule("permit-global-wan", "", "wan", "permit"),
            rule("deny-global-any", "junos-global", "junos-global", "deny"),
        ],
        &zones(),
    );
    let v = verdict(&state).expect("to-scoped global permit must not shadow later global deny");
    assert_eq!(v.action, PolicyAction::Deny);
    assert_eq!(v.policy_id, state.rules[1].policy_id);
    assert_eq!(state.rules[0].hit_counter.test_packet_count(), 0);
    assert_eq!(state.rules[1].hit_counter.test_packet_count(), 1);

    // Host-inbound `from-zone any to-zone junos-host deny` must not drop transit NoRoute.
    let state = parse_policy_state(
        "permit",
        &[rule("deny-any-host", "any", "junos-host", "deny")],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "from-zone any to-zone junos-host deny is self-traffic only and must not drop transit NoRoute"
    );

    // Host-inbound `junos-global match to-zone junos-host deny` must not drop transit NoRoute.
    let state = parse_policy_state(
        "permit",
        &[global_rule("deny-global-host", "", "junos-host", "deny")],
        &zones(),
    );
    assert!(
        verdict(&state).is_none(),
        "junos-global match to-zone junos-host deny is self-traffic only and must not drop transit NoRoute"
    );
}
