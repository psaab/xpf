// #19447: `firewall family any filter` dual-compiles into paired `inet` and
// `inet6` snapshots carrying `origin_family == "any"`. Both compiled arms must
// bind to ONE shared `Arc<ThreeColorPolicerRuntime>` under scope family `"any"`
// so a dual-stack sender gets 1x CIR/CBS aggregate across IPv4 and IPv6
// instead of 2x, while separately authored `family inet` and `family inet6`
// filters of the same name stay completely independent.

use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn paired_filter_snapshots(
    name: &str,
    term_name: &str,
    policer: &str,
    count: &str,
    origin_family: &str,
) -> Vec<FirewallFilterSnapshot> {
    let make_arm = |family: &str| FirewallFilterSnapshot {
        name: name.into(),
        family: family.into(),
        origin_family: origin_family.into(),
        terms: vec![FirewallTermSnapshot {
            name: term_name.into(),
            action: "accept".into(),
            count: count.into(),
            policer: policer.into(),
            ..Default::default()
        }],
    };
    vec![make_arm("inet"), make_arm("inet6")]
}

fn eval_v4(filter: &Filter, bytes: u64, now_ns: u64) -> TxSelectionFilterResult<'_> {
    evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        bytes,
        now_ns,
    )
}

fn eval_v6(filter: &Filter, bytes: u64, now_ns: u64) -> TxSelectionFilterResult<'_> {
    evaluate_filter_ref_tx_selection_runtime_counted(
        filter,
        IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap()),
        PROTO_UDP,
        12345,
        5000,
        0,
        TermMatchExtra::default(),
        bytes,
        now_ns,
    )
}

#[test]
fn family_any_single_rate_policer_shares_one_bucket_across_v4_and_v6_19447() {
    let filters = paired_filter_snapshots("dual-pol", "meter", "sr1", "", "any");
    let policers = vec![PolicerSnapshot {
        name: "sr1".into(),
        bandwidth_bps: 800, // 100 B/s
        burst_bytes: 100,
        discard_excess: true,
        ..Default::default()
    }];
    let state = parse_filter_state(&filters, &policers, &[], "", "").expect("compile filter state");

    // Only ONE runtime must exist, keyed under scope family "any".
    assert_eq!(
        state.three_color_policers.len(),
        1,
        "family-any term policer must mint exactly one shared runtime, not two per-family runtimes"
    );
    let any_scope = PolicerRuntimeScope::for_term("any", "dual-pol", "meter", "sr1");
    assert!(
        state.three_color_policer_by_scope.contains_key(&any_scope),
        "shared runtime must be keyed under PolicerRuntimeScope::for_term(\"any\", ...)"
    );

    let v4_filter = state.filters.get("inet:dual-pol").expect("inet arm");
    let v6_filter = state.filters.get("inet6:dual-pol").expect("inet6 arm");
    let v4_rt = v4_filter.terms[0]
        .three_color_policer
        .as_ref()
        .expect("v4 policer");
    let v6_rt = v6_filter.terms[0]
        .three_color_policer
        .as_ref()
        .expect("v6 policer");
    assert!(
        Arc::ptr_eq(v4_rt, v6_rt),
        "both inet and inet6 arms of a family-any term must share the exact same Arc"
    );

    // Exhaust 1x CBS (100 B) on IPv4 at t=0.
    let r_v4 = eval_v4(v4_filter, 100, 0);
    assert!(!r_v4.policer_drop, "first 100B IPv4 packet within CBS passes");

    // Immediately send a 10B IPv6 packet at t=0: MUST drop because IPv4
    // exhausted the shared 1x CBS bucket! (Pre-fix: IPv6 had its own 100B
    // bucket and wrongly passed.)
    let r_v6 = eval_v6(v6_filter, 10, 0);
    assert!(
        r_v6.policer_drop,
        "IPv6 packet must be dropped immediately after IPv4 exhausts shared family-any CBS (#19447)"
    );

    // Sustained 1x CIR check at t=1s (100 B/s refill = 100 B total across both
    // families, NOT 200 B): 60B IPv6 + 40B IPv4 pass, then 10B IPv6 drops.
    let refill_ns = 1_000_000_000;
    assert!(
        !eval_v6(v6_filter, 60, refill_ns).policer_drop,
        "60B IPv6 after 1s refill must pass within 100B sustained CIR"
    );
    assert!(
        !eval_v4(v4_filter, 40, refill_ns).policer_drop,
        "40B IPv4 after 60B IPv6 must consume remaining 40B of 100B sustained CIR"
    );
    assert!(
        eval_v6(v6_filter, 10, refill_ns).policer_drop,
        "10B IPv6 exceeding combined 100B sustained 1x CIR must drop (#19447)"
    );

    // Status publishes ONE row under family="any" (no double-counting).
    let statuses = state.three_color_policer_statuses();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].family, "any");
    assert_eq!(statuses[0].filter_name, "dual-pol");
    assert_eq!(statuses[0].term_name, "meter");
    assert_eq!(statuses[0].name, "sr1");
    assert_eq!(statuses[0].green_packets, 3);
    assert_eq!(statuses[0].green_bytes, 200);
    assert_eq!(statuses[0].drop_packets, 2);
    assert_eq!(statuses[0].drop_bytes, 20);
}

#[test]
fn family_any_three_color_policer_shares_one_bucket_across_v4_and_v6_19447() {
    for mode in ["single-rate", "two-rate"] {
        let filters = paired_filter_snapshots("dual-3c", "meter", "tc1", "", "any");
        let three_color = vec![ThreeColorPolicerSnapshot {
            name: "tc1".into(),
            mode: mode.into(),
            color_blind: true,
            committed_rate_bytes_per_sec: 100,
            committed_burst_bytes: 100,
            peak_or_excess_rate_bytes_per_sec: if mode == "two-rate" { 200 } else { 0 },
            peak_or_excess_burst_bytes: 100,
            then_action: "discard".into(),
        }];
        let state = parse_filter_state_with_three_color(&filters, &[], &three_color, &[], "", "")
            .expect("compile three-color filter state");

        assert_eq!(
            state.three_color_policers.len(),
            1,
            "mode={mode}: family-any three-color policer must mint one shared runtime"
        );
        let v4_filter = state.filters.get("inet:dual-3c").expect("inet arm");
        let v6_filter = state.filters.get("inet6:dual-3c").expect("inet6 arm");
        assert!(
            Arc::ptr_eq(
                v4_filter.terms[0].three_color_policer.as_ref().unwrap(),
                v6_filter.terms[0].three_color_policer.as_ref().unwrap(),
            ),
            "mode={mode}: both arms must bind to the exact same Arc"
        );

        // Drain green (100B) on IPv4; in srTCM next 100B drains EBS (yellow),
        // in trTCM PBS was already drained by the 100B IPv4 packet (100B PBS).
        let p1 = eval_v4(v4_filter, 100, 0);
        assert!(!p1.policer_drop, "mode={mode}: initial 100B IPv4 packet passes");
        if mode == "single-rate" {
            // Drain EBS (100B) via IPv6 (yellow, passes), then 10B IPv4 is red/drop.
            let p2 = eval_v6(v6_filter, 100, 0);
            assert!(!p2.policer_drop, "srTCM: 100B IPv6 packet within shared EBS is yellow/pass");
            let p3 = eval_v4(v4_filter, 10, 0);
            assert!(p3.policer_drop, "srTCM: IPv4 packet after IPv6 drained shared EBS must drop");
        } else {
            // trTCM with PBS=100B: 100B IPv4 exhausted PBS, so 10B IPv6 immediately drops.
            let p2 = eval_v6(v6_filter, 10, 0);
            assert!(p2.policer_drop, "trTCM: IPv6 packet after IPv4 drained shared PBS must drop");
        }

        let statuses = state.three_color_policer_statuses();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].family, "any");
        assert_eq!(statuses[0].drop_packets, 1);
    }
}

#[test]
fn separate_inet_and_inet6_filters_keep_independent_policer_buckets_19447() {
    // Negative control: separately authored `family inet filter same` and
    // `family inet6 filter same` carry empty origin_family and MUST keep
    // completely independent buckets.
    let filters = paired_filter_snapshots("same", "meter", "sr1", "", "");
    let policers = vec![PolicerSnapshot {
        name: "sr1".into(),
        bandwidth_bps: 800, // 100 B/s
        burst_bytes: 100,
        discard_excess: true,
        ..Default::default()
    }];
    let state = parse_filter_state(&filters, &policers, &[], "", "").expect("compile filter state");

    assert_eq!(
        state.three_color_policers.len(),
        2,
        "separately authored inet and inet6 filters must mint two independent runtimes"
    );
    let v4_filter = state.filters.get("inet:same").expect("inet filter");
    let v6_filter = state.filters.get("inet6:same").expect("inet6 filter");
    let v4_rt = v4_filter.terms[0]
        .three_color_policer
        .as_ref()
        .expect("v4 policer");
    let v6_rt = v6_filter.terms[0]
        .three_color_policer
        .as_ref()
        .expect("v6 policer");
    assert!(
        !Arc::ptr_eq(v4_rt, v6_rt),
        "separately authored inet and inet6 filters must NOT share a policer Arc"
    );
    assert_ne!(v4_rt.id, v6_rt.id);

    // Exhausting IPv4's 100B bucket must NOT drain IPv6's independent 100B bucket.
    assert!(!eval_v4(v4_filter, 100, 0).policer_drop);
    assert!(eval_v4(v4_filter, 10, 0).policer_drop);
    assert!(
        !eval_v6(v6_filter, 100, 0).policer_drop,
        "independent inet6 filter must still have its full 100B CBS"
    );
    assert!(eval_v6(v6_filter, 10, 0).policer_drop);

    let statuses = state.three_color_policer_statuses();
    assert_eq!(statuses.len(), 2);
    let families: Vec<&str> = statuses.iter().map(|s| s.family.as_str()).collect();
    assert!(families.contains(&"inet") && families.contains(&"inet6"));
}

#[test]
fn family_any_policer_and_term_counters_refresh_carry_forward_19447() {
    let any_filters = paired_filter_snapshots("dual-pol", "meter", "sr1", "hits", "any");
    let policers = vec![PolicerSnapshot {
        name: "sr1".into(),
        bandwidth_bps: 800,
        burst_bytes: 100,
        discard_excess: true,
        ..Default::default()
    }];
    let initial = parse_filter_state_with_three_color_preserving(
        &any_filters,
        &policers,
        &[],
        &[],
        "dual-pol",
        "dual-pol",
        None,
    )
    .expect("initial compile");

    let v4_initial = initial.filters.get("inet:dual-pol").unwrap();
    let v6_initial = initial.filters.get("inet6:dual-pol").unwrap();
    // Send 100B IPv4 (passes, drains bucket) + 10B IPv6 (drops) to populate
    // both the shared policer runtime and each arm's #15108 hit counter.
    assert!(!eval_v4(v4_initial, 100, 0).policer_drop);
    assert!(eval_v6(v6_initial, 10, 0).policer_drop);
    flush_recorded_filter_counters();

    // Unchanged refresh must carry forward the shared policer Arc AND each
    // arm's term counter Arc (#15108), with no rotation change reported.
    let refreshed = parse_filter_state_with_three_color_preserving(
        &any_filters,
        &policers,
        &[],
        &[],
        "dual-pol",
        "dual-pol",
        Some(&initial),
    )
    .expect("refreshed compile");
    assert_eq!(
        lo0_filter_families_changed(&initial, &refreshed),
        (false, false),
        "unchanged family-any refresh must not trigger spurious rotation invalidation"
    );

    let v4_ref = refreshed.filters.get("inet:dual-pol").unwrap();
    let v6_ref = refreshed.filters.get("inet6:dual-pol").unwrap();
    assert!(
        Arc::ptr_eq(
            v4_initial.terms[0].three_color_policer.as_ref().unwrap(),
            v4_ref.terms[0].three_color_policer.as_ref().unwrap(),
        ),
        "unchanged family-any refresh must reuse the shared policer runtime Arc"
    );
    assert!(Arc::ptr_eq(
        v4_ref.terms[0].three_color_policer.as_ref().unwrap(),
        v6_ref.terms[0].three_color_policer.as_ref().unwrap(),
    ));
    assert!(
        Arc::ptr_eq(&v4_initial.terms[0].counter, &v4_ref.terms[0].counter),
        "unchanged family-any refresh must preserve inet arm #15108 term counter"
    );
    assert!(
        Arc::ptr_eq(&v6_initial.terms[0].counter, &v6_ref.terms[0].counter),
        "unchanged family-any refresh must preserve inet6 arm #15108 term counter"
    );
    // Carried-forward bucket is still drained at t=0.
    assert!(eval_v6(v6_ref, 10, 0).policer_drop);

    // Switching from family-any (shared) to separate inet/inet6 (independent)
    // changes the policer contract: must mint fresh policer runtimes, reset
    // #15108 hit counters, and signal rotation invalidation on both families.
    let split_filters = paired_filter_snapshots("dual-pol", "meter", "sr1", "hits", "");
    let split = parse_filter_state_with_three_color_preserving(
        &split_filters,
        &policers,
        &[],
        &[],
        "dual-pol",
        "dual-pol",
        Some(&refreshed),
    )
    .expect("split compile");
    assert_eq!(
        lo0_filter_families_changed(&refreshed, &split),
        (true, true),
        "any -> inet/inet6 scope flip must signal rotation invalidation on both families"
    );

    let v4_split = split.filters.get("inet:dual-pol").unwrap();
    let v6_split = split.filters.get("inet6:dual-pol").unwrap();
    assert!(!Arc::ptr_eq(
        v4_ref.terms[0].three_color_policer.as_ref().unwrap(),
        v4_split.terms[0].three_color_policer.as_ref().unwrap(),
    ));
    assert!(!Arc::ptr_eq(
        v4_split.terms[0].three_color_policer.as_ref().unwrap(),
        v6_split.terms[0].three_color_policer.as_ref().unwrap(),
    ));
    assert!(
        !Arc::ptr_eq(&v4_ref.terms[0].counter, &v4_split.terms[0].counter),
        "changing policer scope from family-any to family-inet must mint a fresh #15108 term counter"
    );
    assert!(
        !Arc::ptr_eq(&v6_ref.terms[0].counter, &v6_split.terms[0].counter),
        "changing policer scope from family-any to family-inet6 must mint a fresh #15108 term counter"
    );

    // Reverse transition: separate inet/inet6 -> family-any must also mint a
    // fresh shared policer runtime, reset #15108 counters, and signal rotation.
    let merged_back = parse_filter_state_with_three_color_preserving(
        &any_filters,
        &policers,
        &[],
        &[],
        "dual-pol",
        "dual-pol",
        Some(&split),
    )
    .expect("merged-back compile");
    assert_eq!(
        lo0_filter_families_changed(&split, &merged_back),
        (true, true),
        "inet/inet6 -> any scope flip must signal rotation invalidation on both families"
    );
    let v4_back = merged_back.filters.get("inet:dual-pol").unwrap();
    let v6_back = merged_back.filters.get("inet6:dual-pol").unwrap();
    assert!(Arc::ptr_eq(
        v4_back.terms[0].three_color_policer.as_ref().unwrap(),
        v6_back.terms[0].three_color_policer.as_ref().unwrap(),
    ));
    assert!(!Arc::ptr_eq(
        v4_split.terms[0].three_color_policer.as_ref().unwrap(),
        v4_back.terms[0].three_color_policer.as_ref().unwrap(),
    ));
    assert!(
        !Arc::ptr_eq(&v4_split.terms[0].counter, &v4_back.terms[0].counter),
        "inet -> any scope flip must mint a fresh #15108 term counter"
    );
    assert!(
        !Arc::ptr_eq(&v6_split.terms[0].counter, &v6_back.terms[0].counter),
        "inet6 -> any scope flip must mint a fresh #15108 term counter"
    );
}

#[test]
fn three_color_policer_runtime_equality_and_shape_distinguish_scope_19447() {
    // Directly pin `PartialEq` and `same_runtime_shape_as` against an
    // identical runtime `id` + identical state under differing scopes
    // ("any" vs "inet"), so a 32-bit FNV ID collision cannot alias scopes.
    let state_a = ThreeColorPolicerState::sr_tcm(100, 100, 100, true).expect("srTCM state");
    let state_b = ThreeColorPolicerState::sr_tcm(100, 100, 100, true).expect("srTCM state");
    let state_c = ThreeColorPolicerState::sr_tcm(100, 100, 100, true).expect("srTCM state");

    let rt_any = ThreeColorPolicerRuntime::new_scoped(
        42,
        PolicerRuntimeScope::for_term("any", "f", "t", "p"),
        state_a,
    );
    let rt_inet = ThreeColorPolicerRuntime::new_scoped(
        42,
        PolicerRuntimeScope::for_term("inet", "f", "t", "p"),
        state_b,
    );
    let rt_any_clone = ThreeColorPolicerRuntime::new_scoped(
        42,
        PolicerRuntimeScope::for_term("any", "f", "t", "p"),
        state_c,
    );

    assert_ne!(
        rt_any, rt_inet,
        "PartialEq must distinguish differing PolicerRuntimeScope even with identical id/name"
    );
    assert!(
        !rt_any.same_runtime_shape_as(&rt_inet),
        "same_runtime_shape_as must reject differing PolicerRuntimeScope even with identical id/state"
    );
    assert_eq!(rt_any, rt_any_clone);
    assert!(rt_any.same_runtime_shape_as(&rt_any_clone));
}
