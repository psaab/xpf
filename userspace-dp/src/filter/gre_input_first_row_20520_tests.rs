//! Regression tests for #20520: GRE-input first-row ownership when the
//! first-sorting unit carries no input filter.

use super::*;
use crate::{FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceSnapshot};

fn simple_discard_filter(name: &str, family: &str) -> FirewallFilterSnapshot {
    FirewallFilterSnapshot {
        name: name.to_string(),
        family: family.to_string(),
        origin_family: String::new(),
        terms: vec![FirewallTermSnapshot {
            name: "deny-all".to_string(),
            action: "discard".to_string(),
            ..Default::default()
        }],
    }
}

fn gre_iface(name: &str, ifindex: i32, mode: &str, is_unit: Option<bool>) -> InterfaceSnapshot {
    InterfaceSnapshot {
        name: name.to_string(),
        ifindex,
        is_unit,
        tunnel: true,
        tunnel_mode: mode.to_string(),
        ..Default::default()
    }
}

#[test]
fn gre_input_empty_first_unit_shadows_later_sibling_v4_and_v6_20520() {
    for mode in ["gre", "ip6gre"] {
        // First unit has NO input filter; second sibling names discard filters.
        // Per #10816 / #20520, inbound decap attributes to the first unit row,
        // so the sibling's input filter MUST NOT be installed on the shared ifindex.
        let g0 = gre_iface("gr-0/0/0.0", 77, mode, Some(true));
        let mut g1 = gre_iface("gr-0/0/0.1", 77, mode, Some(true));
        g1.filter_input_v4 = "deny-v4".to_string();
        g1.filter_input_v6 = "deny-v6".to_string();

        let state = parse_filter_state(
            &[
                simple_discard_filter("deny-v4", "inet"),
                simple_discard_filter("deny-v6", "inet6"),
            ],
            &[],
            &[g0, g1],
            "",
            "",
        )
        .expect("GRE input first-row-empty with sibling filter must compile");

        assert!(
            state.iface_filter_v4_fast.get(&77).is_none(),
            "{mode}: empty first GRE unit must shadow sibling v4 input filter"
        );
        assert!(
            state.iface_filter_v6_fast.get(&77).is_none(),
            "{mode}: empty first GRE unit must shadow sibling v6 input filter"
        );
    }
}

#[test]
fn gre_input_base_row_does_not_shadow_first_unit_20520() {
    let base = gre_iface("gr-0/0/0", 78, "gre", Some(false));
    let mut g0 = gre_iface("gr-0/0/0.0", 78, "gre", Some(true));
    g0.filter_input_v4 = "unit0-v4".to_string();
    let mut g1 = gre_iface("gr-0/0/0.1", 78, "gre", Some(true));
    g1.filter_input_v4 = "unit1-v4".to_string();

    let state = parse_filter_state(
        &[
            simple_discard_filter("unit0-v4", "inet"),
            simple_discard_filter("unit1-v4", "inet"),
        ],
        &[],
        &[base, g0, g1],
        "",
        "",
    )
    .expect("base row + filtered first GRE unit must compile");

    assert_eq!(
        state
            .iface_filter_v4_fast
            .get(&78)
            .map(|f| f.name.as_str()),
        Some("unit0-v4"),
        "base row must not claim GRE-input ownership ahead of first unit"
    );
}

#[test]
fn gre_input_shadowed_sibling_still_validates_missing_filter_ref_20520() {
    let g0 = gre_iface("gr-0/0/0.0", 79, "gre", Some(true));
    let mut g1 = gre_iface("gr-0/0/0.1", 79, "gre", Some(true));
    g1.filter_input_v4 = "nonexistent-filter".to_string();

    let err = parse_filter_state(&[], &[], &[g0, g1], "", "")
        .expect_err("typo'd filter ref on shadowed GRE sibling must still fail closed");
    assert!(
        matches!(err, SnapshotIntegrityError::MissingFilterRef { .. }),
        "expected MissingFilterRef, got {err:?}"
    );
}
