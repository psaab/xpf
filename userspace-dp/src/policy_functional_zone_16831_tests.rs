// #16831 — a Junos functional zone (`security zones functional-zone
// management`) is host-only: traffic entering it does not match policies
// and cannot transit to another interface. Loaded from policy.rs as a
// `#[cfg(test)]` sibling.
//
// Before #16831 the zone compiled into an ordinary transit zone, so a
// global permit (or a leniently-loaded management->trust permit)
// forwarded management<->data traffic. RED-on-revert: dropping the
// functional denial in evaluate_policy_result_counted (or the
// functional exclusion from concrete_zone_ids) makes the transit cells
// below return Permit.

use super::*;
use crate::test_zone_ids::*;
use std::net::{IpAddr, Ipv4Addr};

const MGMT_ZONE_ID: u32 = 4242;

fn zones_16831() -> FxHashMap<String, u32> {
    let mut m = FxHashMap::default();
    m.insert("management".to_string(), MGMT_ZONE_ID);
    m.insert("trust".to_string(), TEST_TRUST_ZONE_ID);
    m.insert("untrust".to_string(), TEST_UNTRUST_ZONE_ID);
    m
}

fn functional_16831() -> FxHashSet<u32> {
    let mut s = FxHashSet::default();
    s.insert(MGMT_ZONE_ID);
    s
}

fn any_rule_16831(name: &str, from_zone: &str, to_zone: &str, action: &str) -> PolicyRuleSnapshot {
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

fn eval_16831(state: &PolicyState, from_id: u32, to_id: u32) -> PolicyAction {
    evaluate_policy(
        state,
        from_id,
        to_id,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        6,
        12345,
        22,
    )
}

/// Transit into/out of the functional zone is denied under a global
/// permit AND under default-permit; the ordinary twin pair still
/// forwards under the same global permit (control).
#[test]
fn functional_transit_denied_under_global_and_default_permit_16831() {
    let zones = zones_16831();
    let functional = functional_16831();
    let global = [any_rule_16831("g1", "junos-global", "junos-global", "permit")];

    let state = parse_policy_state_with_functional("deny", &global, &zones, &functional);
    assert_eq!(eval_16831(&state, MGMT_ZONE_ID, TEST_TRUST_ZONE_ID), PolicyAction::Deny);
    assert_eq!(eval_16831(&state, TEST_TRUST_ZONE_ID, MGMT_ZONE_ID), PolicyAction::Deny);
    // Control: ordinary pair still permitted by the same global rule.
    assert_eq!(eval_16831(&state, TEST_TRUST_ZONE_ID, TEST_UNTRUST_ZONE_ID), PolicyAction::Permit);

    // Default-permit cannot rescue functional transit either.
    let state = parse_policy_state_with_functional("permit", &[], &zones, &functional);
    assert_eq!(eval_16831(&state, MGMT_ZONE_ID, TEST_TRUST_ZONE_ID), PolicyAction::Deny);
    assert_eq!(eval_16831(&state, TEST_TRUST_ZONE_ID, MGMT_ZONE_ID), PolicyAction::Deny);
    assert_eq!(eval_16831(&state, TEST_TRUST_ZONE_ID, TEST_UNTRUST_ZONE_ID), PolicyAction::Permit);
}

/// A leniently-loaded zone-pair permit naming the functional zone stays
/// indexed (strict commit rejects it, tolerant load only warns) but can
/// never fire. The twin without the functional mark forwards (control).
#[test]
fn functional_zone_pair_permit_never_fires_16831() {
    let zones = zones_16831();
    let rules = [any_rule_16831("p1", "management", "trust", "permit")];

    let state = parse_policy_state_with_functional("deny", &rules, &zones, &functional_16831());
    assert_eq!(eval_16831(&state, MGMT_ZONE_ID, TEST_TRUST_ZONE_ID), PolicyAction::Deny);

    let twin = parse_policy_state_with_functional("deny", &rules, &zones, &FxHashSet::default());
    assert_eq!(eval_16831(&twin, MGMT_ZONE_ID, TEST_TRUST_ZONE_ID), PolicyAction::Permit);
}

/// #16831/#19240: host-inbound is the functional zone's legitimate traffic,
/// governed solely by `host-inbound-traffic` + `lo0` filter — NOT by
/// `to-zone junos-host` security policies. Matching the Go strict commit gate
/// (`compiler_validate_strict_policy.go`), a functional zone is policy-exempt
/// on the host path too: even a leniently-loaded `from-zone management to-zone
/// junos-host` permit/deny, a wildcard `from-zone any to-zone junos-host` deny,
/// or a global `match to-zone junos-host` deny returns `None` (exempt —
/// delivering via `host-inbound-traffic`), whereas the unmarked twin security
/// zone matches those policies normally.
#[test]
fn functional_host_inbound_still_admitted_16831() {
    let zones = zones_16831();
    let rules = [
        any_rule_16831("host-ssh-permit", "management", "junos-host", "permit"),
        any_rule_16831("host-any-deny", "any", "junos-host", "deny"),
    ];
    let state = parse_policy_state_with_functional("deny", &rules, &zones, &functional_16831());
    let host = evaluate_junos_host_policy(
        &state,
        MGMT_ZONE_ID,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        6,
        12345,
        22,
        None,
        60,
    );
    assert!(
        host.is_none(),
        "functional-zone management must be exempt (None) from junos-host policies, got {host:?}"
    );

    // Control: unmarked security-zone management matches the exact-pair permit,
    // and trust matches the from-zone any deny.
    let twin = parse_policy_state_with_functional("deny", &rules, &zones, &FxHashSet::default());
    let twin_host = evaluate_junos_host_policy(
        &twin,
        MGMT_ZONE_ID,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        6,
        12345,
        22,
        None,
        60,
    );
    assert_eq!(twin_host.map(|r| r.action), Some(PolicyAction::Permit));
    let trust_host = evaluate_junos_host_policy(
        &state,
        TEST_TRUST_ZONE_ID,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        6,
        12345,
        22,
        None,
        60,
    );
    assert_eq!(trust_host.map(|r| r.action), Some(PolicyAction::Deny));
}

fn global_junos_host_rule_19240(
    name: &str,
    match_from_zones: Vec<&str>,
    action: &str,
) -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: name.to_string(),
        from_zone: "junos-global".to_string(),
        to_zone: "junos-global".to_string(),
        match_from_zones: match_from_zones.into_iter().map(str::to_string).collect(),
        match_to_zones: vec![JUNOS_HOST_ZONE_NAME.to_string()],
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: action.to_string(),
        ..Default::default()
    }
}

fn assert_all_rule_hit_counts_zero_19240(state: &PolicyState, context: &str) {
    flush_recorded_policy_hit_counters();
    for rule in &state.rules {
        assert_eq!(
            rule.hit_counter.test_packet_count(),
            0,
            "{context}: functional-zone traffic must not increment hit counter of rule {}",
            rule.rule_id
        );
    }
}

/// #19240: host-bound traffic on a functional zone (`management`) is exempt
/// from wildcard `from-zone any to-zone junos-host` DENY/REJECT, global
/// `match to-zone junos-host` DENY (unscoped and `from-zone any`), explicit
/// leniently-loaded `from-zone management to-zone junos-host` DENY/PERMIT,
/// and flowless fragment-association fail-closed — across SSH, HTTPS, and
/// ICMP — and increments ZERO policy hit counters. Positive control: regular
/// security zones (`trust`/`untrust`) are still denied by the exact same
/// wildcard and global rules and DO increment their hit counters.
#[test]
fn functional_host_bound_exempt_from_wildcard_global_and_explicit_junos_host_deny_19240() {
    let zones = zones_16831();
    let functional = functional_16831();
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let flows: &[(u8, u16, u16, Option<(u8, u8)>, &str)] = &[
        (6, 54321, 22, None, "ssh"),
        (6, 54322, 443, None, "https"),
        (1, 0, 0, Some((8, 0)), "icmp-echo"),
    ];

    // 1. Wildcard `from-zone any to-zone junos-host` DENY and REJECT.
    for action in ["deny", "reject"] {
        let rules = [any_rule_16831(
            "wild-host",
            "any",
            JUNOS_HOST_ZONE_NAME,
            action,
        )];
        let state = parse_policy_state_with_functional("deny", &rules, &zones, &functional);
        for &(proto, sport, dport, icmp, label) in flows {
            let res = evaluate_junos_host_policy(
                &state,
                MGMT_ZONE_ID,
                src,
                dst,
                proto,
                sport,
                dport,
                icmp,
                64,
            );
            assert!(
                res.is_none(),
                "wildcard {action} must not match functional-zone management ({label}), got {res:?}"
            );
        }
        assert_all_rule_hit_counts_zero_19240(&state, &format!("wildcard {action}"));

        // Positive control: regular security zones are still denied/rejected and counted.
        let expected_action = if action == "reject" {
            PolicyAction::Reject
        } else {
            PolicyAction::Deny
        };
        for &(zone_id, zname) in &[
            (TEST_TRUST_ZONE_ID, "trust"),
            (TEST_UNTRUST_ZONE_ID, "untrust"),
        ] {
            let res = evaluate_junos_host_policy(&state, zone_id, src, dst, 6, 54321, 22, None, 64);
            assert_eq!(
                res.map(|r| r.action),
                Some(expected_action),
                "control: regular zone {zname} must hit wildcard {action}"
            );
        }
        flush_recorded_policy_hit_counters();
        assert_eq!(
            state.rules[0].hit_counter.test_packet_count(),
            2,
            "control: regular zones must credit wildcard {action} rule twice"
        );
    }

    // 2. Global `match to-zone junos-host` DENY (both unscoped from-zone and `from-zone any`).
    for (label, from_scope) in [("unscoped", vec![]), ("from-any", vec!["any"])] {
        let rules = [global_junos_host_rule_19240(
            "global-host-deny",
            from_scope,
            "deny",
        )];
        let state = parse_policy_state_with_functional("deny", &rules, &zones, &functional);
        for &(proto, sport, dport, icmp, flow_label) in flows {
            let res = evaluate_junos_host_policy(
                &state,
                MGMT_ZONE_ID,
                src,
                dst,
                proto,
                sport,
                dport,
                icmp,
                64,
            );
            assert!(
                res.is_none(),
                "global ({label}) to-zone junos-host deny must not match management ({flow_label}), got {res:?}"
            );
        }
        assert_all_rule_hit_counts_zero_19240(&state, &format!("global {label}"));

        // Positive control: regular security zones hit the global deny and increment its counter.
        let trust = evaluate_junos_host_policy(
            &state,
            TEST_TRUST_ZONE_ID,
            src,
            dst,
            6,
            54321,
            22,
            None,
            64,
        );
        assert_eq!(trust.map(|r| r.action), Some(PolicyAction::Deny));
        let untrust = evaluate_junos_host_policy(
            &state,
            TEST_UNTRUST_ZONE_ID,
            src,
            dst,
            6,
            54321,
            443,
            None,
            64,
        );
        assert_eq!(untrust.map(|r| r.action), Some(PolicyAction::Deny));
        flush_recorded_policy_hit_counters();
        assert_eq!(state.rules[0].hit_counter.test_packet_count(), 2);
    }

    // 3. Explicit leniently-loaded `from-zone management to-zone junos-host` DENY and PERMIT.
    for action in ["deny", "permit"] {
        let rules = [any_rule_16831(
            "explicit-mgmt-host",
            "management",
            JUNOS_HOST_ZONE_NAME,
            action,
        )];
        let state = parse_policy_state_with_functional("deny", &rules, &zones, &functional);
        for &(proto, sport, dport, icmp, label) in flows {
            let res = evaluate_junos_host_policy(
                &state,
                MGMT_ZONE_ID,
                src,
                dst,
                proto,
                sport,
                dport,
                icmp,
                64,
            );
            assert!(
                res.is_none(),
                "explicit management->junos-host {action} must not match functional zone ({label}), got {res:?}"
            );
        }
        assert_all_rule_hit_counts_zero_19240(&state, &format!("explicit {action}"));
    }

    // 4. Flowless (`l4_present = false`) fragment against port-bearing wildcard DENY:
    // functional zone must not trigger fragment-association fail-closed drop,
    // while regular security zone trust still fails closed (#6465).
    let port_deny = PolicyRuleSnapshot {
        name: "wild-host-https-deny".to_string(),
        from_zone: "any".to_string(),
        to_zone: JUNOS_HOST_ZONE_NAME.to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["junos-https".to_string()],
        application_terms: vec![PolicyApplicationSnapshot {
            name: "junos-https".to_string(),
            protocol: "tcp".to_string(),
            source_port: String::new(),
            destination_port: "443".to_string(),
            icmp_type: None,
            icmp_code: None,
            inactivity_timeout: None,
        }],
        action: "deny".to_string(),
        ..Default::default()
    };
    let state = parse_policy_state_with_functional("deny", &[port_deny], &zones, &functional);
    let mgmt_frag = evaluate_junos_host_policy_l3_aware(
        &state,
        MGMT_ZONE_ID,
        src,
        dst,
        6,
        0,
        0,
        None,
        64,
        false,
    );
    assert!(
        mgmt_frag.is_none(),
        "functional-zone flowless fragment must be exempt from port-bearing junos-host deny, got {mgmt_frag:?}"
    );
    assert_all_rule_hit_counts_zero_19240(&state, "flowless fragment");

    let trust_frag = evaluate_junos_host_policy_l3_aware(
        &state,
        TEST_TRUST_ZONE_ID,
        src,
        dst,
        6,
        0,
        0,
        None,
        64,
        false,
    );
    assert_eq!(
        trust_frag.map(|r| r.action),
        Some(PolicyAction::Deny),
        "control: regular security zone flowless fragment must still fail closed"
    );
}

/// #19240: non-counting re-derivation entry points (`rederive_junos_host_policy_l3_aware_at`
/// and `evaluate_junos_host_policy_l3_aware_without_counting`) used by established-hit
/// re-checks and reconcile also exempt functional zones while continuing to deny
/// regular security zones.
#[test]
fn functional_host_bound_rederive_without_counting_exempt_19240() {
    let zones = zones_16831();
    let rules = [
        any_rule_16831("wild-host-deny", "any", JUNOS_HOST_ZONE_NAME, "deny"),
        global_junos_host_rule_19240("global-host-deny", vec![], "deny"),
    ];
    let state = parse_policy_state_with_functional("deny", &rules, &zones, &functional_16831());
    let src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    assert!(
        rederive_junos_host_policy_l3_aware_at(
            &state,
            MGMT_ZONE_ID,
            src,
            dst,
            6,
            54321,
            22,
            None,
            true,
            1_000
        )
        .is_none()
    );
    assert!(
        evaluate_junos_host_policy_l3_aware_without_counting(
            &state,
            MGMT_ZONE_ID,
            src,
            dst,
            6,
            54321,
            22,
            None,
            true
        )
        .is_none()
    );
    assert_eq!(
        rederive_junos_host_policy_l3_aware_at(
            &state,
            TEST_TRUST_ZONE_ID,
            src,
            dst,
            6,
            54321,
            22,
            None,
            true,
            1_000
        )
        .map(|r| r.action),
        Some(PolicyAction::Deny)
    );
    assert_eq!(
        evaluate_junos_host_policy_l3_aware_without_counting(
            &state,
            TEST_TRUST_ZONE_ID,
            src,
            dst,
            6,
            54321,
            22,
            None,
            true,
        )
        .map(|r| r.action),
        Some(PolicyAction::Deny)
    );
}

/// The wire helper derives the functional id set from ZoneSnapshot rows
/// marked `functional`, skipping unaddressable rows.
#[test]
fn functional_ids_from_snapshot_16831() {
    let zones = vec![
        ZoneSnapshot { name: "management".into(), id: MGMT_ZONE_ID, functional: true, ..Default::default() },
        ZoneSnapshot { name: "trust".into(), id: TEST_TRUST_ZONE_ID, ..Default::default() },
        ZoneSnapshot { name: "ghost".into(), id: 0, functional: true, ..Default::default() },
    ];
    let set = functional_zone_ids_from_snapshot(&zones);
    assert!(set.contains(&MGMT_ZONE_ID));
    assert!(!set.contains(&TEST_TRUST_ZONE_ID));
    assert_eq!(set.len(), 1);
}
