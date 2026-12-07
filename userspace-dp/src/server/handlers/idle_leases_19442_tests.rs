use super::*;
use crate::afxdp::{
    LEASE_EXPORT_CAPTURE_IDLE_TTL_NS, LeaseExportCaptureCache, MAX_LEASE_EXPORT_CAPTURES_PER_KIND,
    serialized_json_len,
};
use crate::nat::DisplayLeaseRecord;

fn state_with_persistent_pool() -> ServerState {
    let mut afxdp = crate::afxdp::Coordinator::new();
    afxdp.test_set_source_nat_rules(&[crate::SourceNATRuleSnapshot {
        name: "r1".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        pool_name: "P".to_string(),
        pool_addresses: vec!["203.0.113.1".to_string()],
        persistent_nat: true,
        ..crate::SourceNATRuleSnapshot::default()
    }]);
    ServerState {
        status: crate::ProcessStatus::default(),
        snapshot: None,
        afxdp,
        state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    }
}

fn activate_lease(state: &ServerState, host_octet: u8, now_ns: u64) -> crate::nat::NatDecision {
    let src_ip: IpAddr = format!("10.0.0.{host_octet}").parse().unwrap();
    let dst_ip: IpAddr = "8.8.8.8".parse().unwrap();
    match state.afxdp.test_match_source_nat_result_for_tuple(
        "lan", "wan", src_ip, dst_ip, 6, 40000, 443, None, None, now_ns,
    ) {
        crate::nat::SourceNatLookup::Matched(nat) => nat,
        other => panic!("fixture: SNAT must match for 10.0.0.{host_octet}, got {other:?}"),
    }
}

fn mint_idle_lease(state: &ServerState, host_octet: u8, now_ns: u64) {
    let src_ip: IpAddr = format!("10.0.0.{host_octet}").parse().unwrap();
    let dst_ip: IpAddr = "8.8.8.8".parse().unwrap();
    let nat = activate_lease(state, host_octet, now_ns);
    let key = crate::session::SessionKey {
        addr_family: 4,
        protocol: 6,
        src_ip,
        dst_ip,
        src_port: 40000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::default(),
        routing_domain: 0,
    };
    state
        .afxdp
        .test_release_source_nat_allocation(&key, nat, now_ns + 1);
}

fn export_idle_page(
    state: &mut ServerState,
    cursor: &str,
    max: u32,
    now_ns: u64,
) -> ControlResponse {
    let req = LeaseExportRequest {
        paged: true,
        cursor: cursor.to_string(),
        max,
    };
    let mut resp = ControlResponse {
        ok: true,
        ..ControlResponse::default()
    };
    export_at(state, Some(&req), now_ns, &mut resp);
    resp
}

fn export_display_page(
    state: &mut ServerState,
    cursor: &str,
    max: u32,
    now_ns: u64,
) -> ControlResponse {
    let req = LeaseExportRequest {
        paged: true,
        cursor: cursor.to_string(),
        max,
    };
    let mut resp = ControlResponse {
        ok: true,
        ..ControlResponse::default()
    };
    export_display_at(state, Some(&req), now_ns, &mut resp);
    resp
}

fn parse_cursor_token(cursor: &str) -> u64 {
    let mut parts = cursor.split(':');
    let _kind = parts.next().expect("cursor kind");
    parts
        .next()
        .expect("cursor token")
        .parse()
        .expect("numeric token")
}

/// #19442 RED-on-revert: live allocator churn between pages of
/// `export_idle_leases` must never skip surviving rows, never error with
/// `cursor beyond population` when the live set shrinks, and never
/// duplicate boundary rows when earlier keys enter.
#[test]
fn export_idle_leases_survives_mid_export_removal_shrink_and_insertion_19442() {
    // 1. Removing a row inside page 1 between page 1 and page 2: zero skips.
    let mut state = state_with_persistent_pool();
    for host in 1..=5 {
        mint_idle_lease(&state, host, 1_000);
    }
    let p1 = export_idle_page(&mut state, "", 2, 2_000);
    assert!(p1.ok && p1.lease_export_more);
    let p1_ips: Vec<&str> = p1.idle_leases.iter().map(|r| r.src_ip.as_str()).collect();
    assert_eq!(p1_ips, vec!["10.0.0.1", "10.0.0.2"]);
    // Activate 10.0.0.1 so it leaves the live idle set ahead of offset 2.
    let _active = activate_lease(&state, 1, 2_500);
    assert_eq!(state.afxdp.export_idle_persistent_leases(3_000).len(), 4);
    let p2 = export_idle_page(&mut state, &p1.lease_export_continuation, 2, 3_000);
    assert!(p2.ok, "page 2 failed: {}", p2.error);
    let p2_ips: Vec<&str> = p2.idle_leases.iter().map(|r| r.src_ip.as_str()).collect();
    assert_eq!(
        p2_ips,
        vec!["10.0.0.3", "10.0.0.4"],
        "removing a page-1 row must not skip 10.0.0.3"
    );
    let p3 = export_idle_page(&mut state, &p2.lease_export_continuation, 2, 3_500);
    assert!(p3.ok && !p3.lease_export_more && p3.lease_export_continuation.is_empty());
    let p3_ips: Vec<&str> = p3.idle_leases.iter().map(|r| r.src_ip.as_str()).collect();
    assert_eq!(p3_ips, vec!["10.0.0.5"]);
    assert_eq!(state.afxdp.lease_export_captures.idle.active_len(), 0);

    // 2. Shrinking live population below page 1's end offset: clean tail, no error.
    let mut state = state_with_persistent_pool();
    for host in 1..=4 {
        mint_idle_lease(&state, host, 1_000);
    }
    let p1 = export_idle_page(&mut state, "", 3, 2_000);
    assert!(p1.ok && p1.lease_export_more);
    assert_eq!(p1.idle_leases.len(), 3);
    for host in 1..=3 {
        let _ = activate_lease(&state, host, 2_500);
    }
    assert_eq!(state.afxdp.export_idle_persistent_leases(3_000).len(), 1);
    let p2 = export_idle_page(&mut state, &p1.lease_export_continuation, 3, 3_000);
    assert!(
        p2.ok,
        "shrinking live count below offset must not fail: {}",
        p2.error
    );
    assert!(!p2.lease_export_more && p2.lease_export_continuation.is_empty());
    let p2_ips: Vec<&str> = p2.idle_leases.iter().map(|r| r.src_ip.as_str()).collect();
    assert_eq!(p2_ips, vec!["10.0.0.4"]);

    // 3. Inserting a row before page 1's end: zero duplicated boundary rows.
    let mut state = state_with_persistent_pool();
    for host in 2..=5 {
        mint_idle_lease(&state, host, 1_000);
    }
    let p1 = export_idle_page(&mut state, "", 2, 2_000);
    assert!(p1.ok && p1.lease_export_more);
    let p1_ips: Vec<&str> = p1.idle_leases.iter().map(|r| r.src_ip.as_str()).collect();
    assert_eq!(p1_ips, vec!["10.0.0.2", "10.0.0.3"]);
    mint_idle_lease(&state, 1, 2_500);
    assert_eq!(state.afxdp.export_idle_persistent_leases(3_000).len(), 5);
    let p2 = export_idle_page(&mut state, &p1.lease_export_continuation, 2, 3_000);
    assert!(p2.ok && !p2.lease_export_more && p2.lease_export_continuation.is_empty());
    let p2_ips: Vec<&str> = p2.idle_leases.iter().map(|r| r.src_ip.as_str()).collect();
    assert_eq!(
        p2_ips,
        vec!["10.0.0.4", "10.0.0.5"],
        "inserting 10.0.0.1 must not duplicate boundary row 10.0.0.3"
    );
}

/// #19442 RED-on-revert: `export_persistent_lease_display` shares the same
/// churn immunity (expiry removal, shrink below offset, earlier insertion)
/// and rejects cursors minted by `export_idle_leases` (and vice versa).
#[test]
fn export_display_leases_survives_mid_export_churn_and_isolates_cursors_19442() {
    let sec = 1_000_000_000u64;
    // 1. Expiry removal inside page 1: zero skips.
    let mut state = state_with_persistent_pool();
    mint_idle_lease(&state, 1, 1_000); // expires at 300s + 1001ns
    for host in 2..=5 {
        mint_idle_lease(&state, host, 10 * sec); // expires at 310s + 1ns
    }
    let p1 = export_display_page(&mut state, "", 2, 299 * sec);
    assert!(p1.ok && p1.lease_export_more);
    let p1_ips: Vec<&str> = p1
        .display_leases
        .iter()
        .map(|r| r.src_ip.as_str())
        .collect();
    assert_eq!(p1_ips, vec!["10.0.0.1", "10.0.0.2"]);
    // Cross-verb isolation: display cursor rejected by idle export.
    let wrong_verb = export_idle_page(&mut state, &p1.lease_export_continuation, 2, 299 * sec);
    assert!(!wrong_verb.ok, "idle export must reject display cursor");
    assert!(!wrong_verb.lease_export_more && wrong_verb.lease_export_continuation.is_empty());
    // Advance 2s (within 30s capture TTL): 10.0.0.1 expires in live allocator.
    assert_eq!(
        state
            .afxdp
            .export_display_persistent_leases(301 * sec)
            .len(),
        4
    );
    let p2 = export_display_page(&mut state, &p1.lease_export_continuation, 2, 301 * sec);
    assert!(p2.ok, "display page 2 failed: {}", p2.error);
    let p2_ips: Vec<&str> = p2
        .display_leases
        .iter()
        .map(|r| r.src_ip.as_str())
        .collect();
    assert_eq!(p2_ips, vec!["10.0.0.3", "10.0.0.4"]);
    let p3 = export_display_page(&mut state, &p2.lease_export_continuation, 2, 302 * sec);
    assert!(p3.ok && !p3.lease_export_more && p3.lease_export_continuation.is_empty());
    assert_eq!(p3.display_leases[0].src_ip, "10.0.0.5");

    // 2. Live display population shrinks below page-1 offset: no error.
    let mut state = state_with_persistent_pool();
    for host in 1..=3 {
        mint_idle_lease(&state, host, 1_000);
    }
    mint_idle_lease(&state, 4, 10 * sec);
    let p1 = export_display_page(&mut state, "", 3, 299 * sec);
    assert!(p1.ok && p1.lease_export_more);
    assert_eq!(
        state
            .afxdp
            .export_display_persistent_leases(301 * sec)
            .len(),
        1
    );
    let p2 = export_display_page(&mut state, &p1.lease_export_continuation, 3, 301 * sec);
    assert!(p2.ok && !p2.lease_export_more && p2.lease_export_continuation.is_empty());
    assert_eq!(p2.display_leases.len(), 1);
    assert_eq!(p2.display_leases[0].src_ip, "10.0.0.4");

    // 3. Earlier insertion before page 2: zero boundary duplicate + reverse cross-verb refusal.
    let mut state = state_with_persistent_pool();
    for host in 2..=5 {
        mint_idle_lease(&state, host, 1_000);
    }
    let idle_p1 = export_idle_page(&mut state, "", 2, 2_000);
    assert!(idle_p1.ok && idle_p1.lease_export_more);
    let wrong = export_display_page(&mut state, &idle_p1.lease_export_continuation, 2, 2_000);
    assert!(!wrong.ok, "display export must reject idle cursor");
    let p1 = export_display_page(&mut state, "", 2, 2_000);
    mint_idle_lease(&state, 1, 2_500);
    let p2 = export_display_page(&mut state, &p1.lease_export_continuation, 2, 3_000);
    assert!(p2.ok && !p2.lease_export_more);
    let p2_ips: Vec<&str> = p2
        .display_leases
        .iter()
        .map(|r| r.src_ip.as_str())
        .collect();
    assert_eq!(p2_ips, vec!["10.0.0.4", "10.0.0.5"]);
}

/// #19442 fail-closed cursor validation, replay refusal, TTL refresh + expiry,
/// true LRU capture eviction, standby periodic prune, and structural
/// invalidation across `clear`, `stop_inner`, and config reload.
#[test]
fn lease_export_cursor_fail_closed_ttl_lru_and_lifecycle_invalidation_19442() {
    let mut state = state_with_persistent_pool();
    for host in 1..=8 {
        mint_idle_lease(&state, host, 1_000);
    }
    let t0 = 2_000u64;
    let p1 = export_idle_page(&mut state, "", 2, t0);
    assert!(p1.ok && p1.lease_export_more);
    assert_eq!(p1.lease_export_continuation, "idle:1:2");

    // Malformed / forged / non-canonical cursors fail closed and clear metadata.
    for bad in [
        "x",
        "0",
        "2",
        "idle:0:2",
        "idle:1:0",
        "idle:01:2",
        "idle:1:02",
        "idle:+1:2",
        "idle:1:2:extra",
        "idle:1:99",
        "idle:999:2",
    ] {
        let mut r = ControlResponse {
            ok: true,
            lease_export_more: true,
            lease_export_continuation: "stale".to_string(),
            ..ControlResponse::default()
        };
        let req = LeaseExportRequest {
            paged: true,
            cursor: bad.to_string(),
            max: 2,
        };
        export_at(&mut state, Some(&req), t0, &mut r);
        assert!(!r.ok, "corrupt cursor {bad:?} must fail closed");
        assert!(
            !r.error.is_empty() && !r.lease_export_more && r.lease_export_continuation.is_empty(),
            "error response for {bad:?} must clear paging metadata"
        );
    }

    // Advance to page 2 at t0 + 10; replaying page 1's cursor must fail closed.
    let p2 = export_idle_page(&mut state, &p1.lease_export_continuation, 2, t0 + 10);
    assert!(p2.ok && p2.lease_export_more);
    let replay = export_idle_page(&mut state, &p1.lease_export_continuation, 2, t0 + 20);
    assert!(!replay.ok, "replaying earlier page cursor must fail closed");

    // TTL refresh proof: past t0 + TTL, capture is STILL live because page 2
    // refreshed last_used_ns to t0 + 10 (t0 + TTL + 5 - (t0 + 10) = TTL - 5).
    let t_refresh = t0 + LEASE_EXPORT_CAPTURE_IDLE_TTL_NS + 5;
    let p3 = export_idle_page(&mut state, &p2.lease_export_continuation, 2, t_refresh);
    assert!(
        p3.ok && p3.lease_export_more,
        "page 2 must refresh last_used_ns so capture survives past initial t0+TTL"
    );
    // Now advance past t_refresh + TTL: capture expires and is pruned.
    let expired = export_idle_page(
        &mut state,
        &p3.lease_export_continuation,
        2,
        t_refresh + LEASE_EXPORT_CAPTURE_IDLE_TTL_NS + 1,
    );
    assert!(!expired.ok, "expired capture cursor must fail closed");
    assert_eq!(state.afxdp.lease_export_captures.idle.active_len(), 0);

    // True LRU proof (cap = 2): start c1@+100, c2@+200, TOUCH c1@+250 so c2 is
    // strictly least-recently-used, then start c3@+300. c2 must be evicted
    // while c1's live continuation AND c3 both succeed.
    let t_lru = t_refresh + LEASE_EXPORT_CAPTURE_IDLE_TTL_NS + 100;
    let c1 = export_idle_page(&mut state, "", 2, t_lru);
    let c2 = export_idle_page(&mut state, "", 2, t_lru + 100);
    let c1_p2 = export_idle_page(&mut state, &c1.lease_export_continuation, 2, t_lru + 150);
    assert!(c1_p2.ok && c1_p2.lease_export_more);
    let c3 = export_idle_page(&mut state, "", 2, t_lru + 200);
    assert_eq!(
        state.afxdp.lease_export_captures.idle.active_len(),
        MAX_LEASE_EXPORT_CAPTURES_PER_KIND
    );
    assert!(
        !export_idle_page(&mut state, &c2.lease_export_continuation, 2, t_lru + 250).ok,
        "LRU capture c2 (older last_used_ns than touched c1) must be evicted"
    );
    let c1_p3 = export_idle_page(&mut state, &c1_p2.lease_export_continuation, 2, t_lru + 250);
    assert!(
        c1_p3.ok && c1_p3.lease_export_more,
        "recently touched c1 must survive c3 insertion"
    );
    let c3_p2 = export_idle_page(&mut state, &c3.lease_export_continuation, 2, t_lru + 250);
    assert!(c3_p2.ok && c3_p2.lease_export_more);

    // Active display capture alongside idle captures before `clear()`.
    let d1 = export_display_page(&mut state, "", 2, t_lru + 260);
    assert!(d1.ok && d1.lease_export_more);
    assert_eq!(state.afxdp.lease_export_captures.display.active_len(), 1);

    // `clear` invalidates BOTH idle and display live captures and preserves
    // strictly monotonic token allocation across clear.
    let mut clear_resp = ControlResponse::default();
    clear(&mut state, &mut clear_resp);
    assert!(clear_resp.ok);
    assert_eq!(state.afxdp.lease_export_captures.idle.active_len(), 0);
    assert_eq!(state.afxdp.lease_export_captures.display.active_len(), 0);
    assert!(
        !export_idle_page(&mut state, &c3_p2.lease_export_continuation, 2, t_lru + 300).ok,
        "live idle cursor c3_p2 must fail closed after clear"
    );
    assert!(
        !export_display_page(&mut state, &d1.lease_export_continuation, 2, t_lru + 300).ok,
        "live display cursor d1 must fail closed after clear"
    );
    for host in 1..=3 {
        mint_idle_lease(&state, host, t_lru + 400);
    }
    let post_clear = export_idle_page(&mut state, "", 2, t_lru + 500);
    assert!(post_clear.ok && post_clear.lease_export_more);
    assert_ne!(
        post_clear.lease_export_continuation, p1.lease_export_continuation,
        "post-clear capture must never reuse token 1"
    );
    assert!(
        parse_cursor_token(&post_clear.lease_export_continuation)
            > parse_cursor_token(&c3.lease_export_continuation),
        "post-clear token ({}) must strictly exceed pre-clear token ({})",
        post_clear.lease_export_continuation,
        c3.lease_export_continuation
    );

    // 1 Hz standby periodic prune (`LeaseExportCaptures::prune_expired`) reclaims
    // abandoned idle + display captures without needing another export call.
    let d2 = export_display_page(&mut state, "", 2, t_lru + 500);
    assert!(d2.ok && d2.lease_export_more);
    assert_eq!(state.afxdp.lease_export_captures.idle.active_len(), 1);
    assert_eq!(state.afxdp.lease_export_captures.display.active_len(), 1);
    state
        .afxdp
        .lease_export_captures
        .prune_expired(t_lru + 500 + LEASE_EXPORT_CAPTURE_IDLE_TTL_NS + 1);
    assert_eq!(state.afxdp.lease_export_captures.idle.active_len(), 0);
    assert_eq!(state.afxdp.lease_export_captures.display.active_len(), 0);

    // Structural invalidation on `stop_inner`: both idle & display cleared.
    let s_idle = export_idle_page(&mut state, "", 2, t_lru + 600);
    let s_disp = export_display_page(&mut state, "", 2, t_lru + 600);
    assert!(s_idle.ok && s_idle.lease_export_more);
    assert!(s_disp.ok && s_disp.lease_export_more);
    state.afxdp.stop_inner(false);
    assert_eq!(state.afxdp.lease_export_captures.idle.active_len(), 0);
    assert_eq!(state.afxdp.lease_export_captures.display.active_len(), 0);
    assert!(!export_idle_page(&mut state, &s_idle.lease_export_continuation, 2, t_lru + 700).ok);
    assert!(
        !export_display_page(&mut state, &s_disp.lease_export_continuation, 2, t_lru + 700).ok
    );

    // Structural invalidation on config reload (`refresh_runtime_snapshot`).
    let mut state = state_with_persistent_pool();
    for host in 1..=3 {
        mint_idle_lease(&state, host, 1_000);
    }
    let r_idle = export_idle_page(&mut state, "", 2, 2_000);
    let r_disp = export_display_page(&mut state, "", 2, 2_000);
    assert!(r_idle.ok && r_idle.lease_export_more);
    assert!(r_disp.ok && r_disp.lease_export_more);
    state
        .afxdp
        .refresh_runtime_snapshot(&crate::ConfigSnapshot {
            generation: 1,
            ..crate::ConfigSnapshot::default()
        })
        .expect("refresh_runtime_snapshot must succeed");
    assert_eq!(state.afxdp.lease_export_captures.idle.active_len(), 0);
    assert_eq!(state.afxdp.lease_export_captures.display.active_len(), 0);
    assert!(!export_idle_page(&mut state, &r_idle.lease_export_continuation, 2, 3_000).ok);
    assert!(!export_display_page(&mut state, &r_disp.lease_export_continuation, 2, 3_000).ok);
}

/// #19442: unpaged single-shot compatibility for both verbs, fail-closed drop on
/// fallible serialization inside `continue_page`, exact `JsonByteCounter` vs
/// `serde_json::to_vec` parity, and strict total ordering across typed pool IDs
/// and multi-octet IPv4/IPv6 addresses.
#[test]
fn lease_export_unpaged_error_cleanup_json_parity_and_sort_order_19442() {
    // 1. Unpaged (`None` and `paged: false`) returns all rows sorted and retains zero captures.
    let mut state = state_with_persistent_pool();
    for host in [10u8, 2, 1] {
        mint_idle_lease(&state, host, 1_000);
    }
    for req in [
        None,
        Some(LeaseExportRequest {
            paged: false,
            cursor: "ignored-when-unpaged".to_string(),
            max: 1,
        }),
    ] {
        let mut idle_resp = ControlResponse::default();
        export_at(&mut state, req.as_ref(), 2_000, &mut idle_resp);
        assert!(
            idle_resp.ok
                && !idle_resp.lease_export_more
                && idle_resp.lease_export_continuation.is_empty()
        );
        let ips: Vec<&str> = idle_resp
            .idle_leases
            .iter()
            .map(|r| r.src_ip.as_str())
            .collect();
        assert_eq!(ips, vec!["10.0.0.1", "10.0.0.2", "10.0.0.10"]);
        assert_eq!(
            serialized_json_len(&idle_resp).unwrap(),
            serde_json::to_vec(&idle_resp).unwrap().len()
        );
        assert_eq!(state.afxdp.lease_export_captures.idle.active_len(), 0);

        let mut disp_resp = ControlResponse::default();
        export_display_at(&mut state, req.as_ref(), 2_000, &mut disp_resp);
        assert!(
            disp_resp.ok
                && !disp_resp.lease_export_more
                && disp_resp.lease_export_continuation.is_empty()
        );
        let ips: Vec<&str> = disp_resp
            .display_leases
            .iter()
            .map(|r| r.src_ip.as_str())
            .collect();
        assert_eq!(ips, vec!["10.0.0.1", "10.0.0.2", "10.0.0.10"]);
        assert_eq!(
            serialized_json_len(&disp_resp).unwrap(),
            serde_json::to_vec(&disp_resp).unwrap().len()
        );
        assert_eq!(state.afxdp.lease_export_captures.display.active_len(), 0);
    }

    // 2. Fallible serialization in `continue_page` removes capture fail-closed.
    struct FailSerialize;
    impl serde::Serialize for FailSerialize {
        fn serialize<S: serde::Serializer>(&self, _s: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("injected serialize error"))
        }
    }
    let mut cache = LeaseExportCaptureCache::<u32>::default();
    let (_, more, cursor) = cache
        .start_page(
            CURSOR_KIND_IDLE,
            vec![1, 2, 3],
            1,
            LEASE_EXPORT_PAGE_BUDGET,
            100,
            |v| *v,
        )
        .expect("page 1 succeeds");
    assert!(more && cache.active_len() == 1);
    assert!(
        cache
            .continue_page(
                CURSOR_KIND_IDLE,
                &cursor,
                1,
                LEASE_EXPORT_PAGE_BUDGET,
                110,
                |_| FailSerialize,
            )
            .is_err()
    );
    assert_eq!(
        cache.active_len(),
        0,
        "serialization failure in continue_page must drop capture fail-closed"
    );

    // 3. Strict total order across typed LeasePoolId (including same pool_name
    // tie-break between Source("nat64-0") and Nat64) and binary IPv4/IPv6 order.
    let make_idle = |pool: LeasePoolId, pool_name: &str, src_ip: &str| PoolIdleLease {
        pool,
        pool_name: pool_name.to_string(),
        lease: IdleLeaseRecord {
            protocol: 6,
            src_ip: src_ip.parse().unwrap(),
            src_port: 40000,
            routing_scope: 0,
            egress_scope: 0,
            mint_from_zone: None,
            remote: None,
            permit_any_remote: false,
            permitted_remotes: Vec::new(),
            translated_ip: "203.0.113.1".parse().unwrap(),
            translated_port: 1024,
            address_only: false,
            deterministic: false,
            deterministic_identity: None,
            remaining_ns: 1_000,
            timeout_ns: 300_000_000_000,
        },
    };
    let make_disp = |pool: LeasePoolId, pool_name: &str, src_ip: &str| PoolDisplayLease {
        pool,
        pool_name: pool_name.to_string(),
        lease: DisplayLeaseRecord {
            protocol: 6,
            src_ip: src_ip.parse().unwrap(),
            src_port: 40000,
            routing_scope: 0,
            egress_scope: 0,
            remote: None,
            permit_any_remote: false,
            permitted_remotes: Vec::new(),
            translated_ip: "203.0.113.1".parse().unwrap(),
            translated_port: 1024,
            address_only: false,
            deterministic: false,
            deterministic_identity: None,
            remaining_ns: 1_000,
            timeout_ns: 300_000_000_000,
            active_flows: 1,
        },
    };
    let p_a = [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
    let p_b = [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut idle_rows = vec![
        make_idle(
            LeasePoolId::Nat64 {
                prefix: p_b,
                scope: "s1".into(),
                mode: LeasePoolMode::RoundRobin,
            },
            "nat64-0",
            "2001:db8::10",
        ),
        make_idle(
            LeasePoolId::Nat64 {
                prefix: p_a,
                scope: "s2".into(),
                mode: LeasePoolMode::RoundRobin,
            },
            "nat64-0",
            "2001:db8::2",
        ),
        make_idle(
            LeasePoolId::Nat64 {
                prefix: p_a,
                scope: "s1".into(),
                mode: LeasePoolMode::Deterministic,
            },
            "nat64-0",
            "2001:db8::10",
        ),
        make_idle(
            LeasePoolId::Source("nat64-0".into()),
            "nat64-0",
            "10.0.0.10",
        ),
        make_idle(
            LeasePoolId::Source("nat64-0".into()),
            "nat64-0",
            "10.0.0.2",
        ),
        make_idle(
            LeasePoolId::Legacy("nat64-0".into()),
            "nat64-0",
            "10.0.0.2",
        ),
    ];
    idle_rows.sort_unstable_by(cmp_pool_idle_lease);
    let ordered: Vec<(u8, String)> = idle_rows
        .iter()
        .map(|r| (r.pool.wire_kind(), r.lease.src_ip.to_string()))
        .collect();
    assert_eq!(
        ordered,
        vec![
            (0, "10.0.0.2".to_string()),
            (1, "10.0.0.2".to_string()),
            (1, "10.0.0.10".to_string()),
            (2, "2001:db8::10".to_string()),
            (3, "2001:db8::2".to_string()),
            (3, "2001:db8::10".to_string()),
        ]
    );
    // Display comparator agrees on identical pool/IP ordering.
    let mut disp_rows = vec![
        make_disp(
            LeasePoolId::Source("nat64-0".into()),
            "nat64-0",
            "10.0.0.10",
        ),
        make_disp(
            LeasePoolId::Nat64 {
                prefix: p_a,
                scope: "s1".into(),
                mode: LeasePoolMode::RoundRobin,
            },
            "nat64-0",
            "2001:db8::2",
        ),
        make_disp(
            LeasePoolId::Source("nat64-0".into()),
            "nat64-0",
            "10.0.0.2",
        ),
    ];
    disp_rows.sort_unstable_by(cmp_pool_display_lease);
    let disp_ordered: Vec<(u8, String)> = disp_rows
        .iter()
        .map(|r| (r.pool.wire_kind(), r.lease.src_ip.to_string()))
        .collect();
    assert_eq!(
        disp_ordered,
        vec![
            (1, "10.0.0.2".to_string()),
            (1, "10.0.0.10".to_string()),
            (3, "2001:db8::2".to_string()),
        ]
    );
}
