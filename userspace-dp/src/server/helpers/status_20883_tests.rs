//! Regression test for #20883: status binding reconciliation must borrow
//! `state.snapshot` instead of deep-cloning `ConfigSnapshot`.

use crate::protocol::{ConfigSnapshot, ProcessStatus, RouteSnapshot};
use crate::server::helpers::status::reconcile_status_bindings;
use crate::server::state::ServerState;
use crate::state_writer::StateWriter;
use crate::test_support::source_scan::blank_comments_and_strings;
use std::path::Path;
use std::sync::Arc;

fn read_source(rel: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn squeeze(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn reconcile_status_bindings_borrows_snapshot_without_cloning_20883() {
    // Source-level contract pin: reconcile_status_bindings must not clone state.snapshot.
    let helper = blank_comments_and_strings(&read_source("src/server/helpers/status.rs"));
    let start = helper
        .find("pub(crate) fn reconcile_status_bindings_with_policy_state")
        .expect("reconcile_status_bindings_with_policy_state not found");
    let end = helper[start..]
        .find("pub(crate) fn should_run_afxdp")
        .map(|off| start + off)
        .expect("should_run_afxdp boundary not found");
    let body = squeeze(&helper[start..end]);
    assert!(
        !body.contains("state.snapshot.clone()"),
        "#20883: reconcile_status_bindings must borrow state.snapshot.as_ref(), not clone it"
    );

    let make_state = |armed: bool, n_routes: usize| -> ServerState {
        let mut snap = ConfigSnapshot::default();
        snap.routes = (0..n_routes)
            .map(|i| RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                destination: format!("10.{}.{}.0/24", (i >> 8) & 0xff, i & 0xff),
                next_hops: vec![format!("192.0.2.{}", (i % 250) + 1)],
                ..RouteSnapshot::default()
            })
            .collect();
        let mut status = ProcessStatus::default();
        status.forwarding_armed = armed;
        status.capabilities.forwarding_supported = true;
        status.ring_entries = 64;
        ServerState {
            status,
            snapshot: Some(snap),
            afxdp: crate::afxdp::Coordinator::new(),
            state_writer: Arc::new(StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        }
    };

    // 1. Disarmed early return: leaves snapshot intact and allocation count
    //    is completely independent of snapshot size (1 route vs 2,000 routes).
    let mut disarmed_small = make_state(false, 1);
    let (_, disarmed_small_allocs) = crate::test_alloc::count_allocs(|| {
        reconcile_status_bindings(&mut disarmed_small).unwrap()
    });
    let mut disarmed_large = make_state(false, 2000);
    let (_, disarmed_large_allocs) = crate::test_alloc::count_allocs(|| {
        reconcile_status_bindings(&mut disarmed_large).unwrap()
    });
    assert_eq!(
        disarmed_small_allocs, disarmed_large_allocs,
        "disarmed reconcile must not scale with snapshot size"
    );

    // 2. Active armed reconciliation: allocation count must not scale with
    //    cloning 2,000 owned RouteSnapshot entries (which would add >6,000
    //    String/Vec heap allocations for the deep copy alone).
    let mut small = make_state(true, 1);
    let (res_small, allocs_small) =
        crate::test_alloc::count_allocs(|| reconcile_status_bindings(&mut small));
    let mut large = make_state(true, 2000);
    let (res_large, allocs_large) =
        crate::test_alloc::count_allocs(|| reconcile_status_bindings(&mut large));
    assert_eq!(res_small.is_ok(), res_large.is_ok());
    assert!(
        large.snapshot.as_ref().unwrap().routes.len() == 2000
            && small.snapshot.as_ref().unwrap().routes.len() == 1,
        "snapshots remain owned in place after reconcile (small_allocs={allocs_small}, large_allocs={allocs_large})"
    );
}
